//! Recipe declarations, original-byte comparisons and replay decisions.
use critx_protocol::{
    Action, Code, P, Refusal,
    verification::{
        MAX_ARGV, MAX_BINDINGS_PER_STEP, MAX_ENV, MAX_STEPS, MAX_VERIFICATION_RECIPE_BYTES,
        ProjectOnboardingMode, ReplayVerdict, VERIFICATION_RECIPE_FORMAT,
        VERIFICATION_RECIPE_SCHEMA, VerificationLanguage, VerificationPillar, VerificationRecipe,
        VerificationStrength, VerifierDriver, admit_replay_step,
    },
};
use critx_wire::{Bytes, Key, Limits, canonical_json_bytes, inventory_bytes, sha256_hex};
use serde_json::{Value, json};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const GOLDEN: &str = include_str!("golden/verification-recipe.json");

fn schema() -> Result<jsonschema::Validator> {
    Ok(jsonschema::validator_for(&serde_json::from_slice(
        VERIFICATION_RECIPE_SCHEMA,
    )?)?)
}

fn recipe() -> Result<VerificationRecipe> {
    Ok(VerificationRecipe::decode(
        GOLDEN.as_bytes(),
        &Limits::default(),
    )?)
}

fn change(at: &str, value: Value) -> Result<Value> {
    let mut v: Value = serde_json::from_str(GOLDEN)?;
    *v.pointer_mut(at).ok_or_else(|| format!("missing {at}"))? = value;
    Ok(v)
}

fn decode_value(value: &Value) -> Result<P<VerificationRecipe>> {
    Ok(VerificationRecipe::decode(
        &serde_json::to_vec(value)?,
        &Limits::default(),
    ))
}

fn refused<T>(result: P<T>, code: Code, pointer: &str) -> Result {
    let err = result
        .err()
        .ok_or_else(|| format!("accepted invalid input at {pointer}"))?;
    assert_eq!(err, Refusal::new(code, None, pointer));
    Ok(())
}

fn constructed_error(recipe: &VerificationRecipe) -> Result<Refusal> {
    let error = recipe.validate().err().ok_or("accepted invalid recipe")?;
    assert_eq!(recipe.encode(), Err(error.clone()));
    assert_eq!(recipe.all_bindings(), Err(error.clone()));
    Ok(error)
}

fn reject_constructed(recipe: &VerificationRecipe) -> Result {
    let error = constructed_error(recipe)?;
    let decoded = decode_value(&serde_json::to_value(recipe)?)?;
    if error.code == Code::Limit {
        assert_eq!(decoded, Err(error));
    } else {
        assert!(decoded.is_err());
    }
    Ok(())
}

/// Verifies: FND-07-1.
#[test]
fn explicit_reader_round_trips_all_four_pillars() -> Result {
    use VerificationLanguage::{C, Cpp, Rust};
    use VerificationPillar::{ModelCheck, Prover, StaticAnalysis, Test};
    use VerifierDriver::{CTest, CargoNextest, Cbmc, ClangTidy, Cppcheck, Kani, Lean};
    let recipe = recipe()?;
    assert_eq!(VerificationRecipe::FORMAT, VERIFICATION_RECIPE_FORMAT);
    assert_eq!(VERIFICATION_RECIPE_FORMAT, "critx.verification-recipe/1");
    assert!(critx_protocol::formats().any(|f| f.id == VERIFICATION_RECIPE_FORMAT));
    assert!(
        !critx_protocol::REFERENCE_FORMATS
            .iter()
            .any(|(id, _)| *id == VERIFICATION_RECIPE_FORMAT)
    );
    refused(
        critx_protocol::decode(
            VERIFICATION_RECIPE_FORMAT,
            GOLDEN.as_bytes(),
            &Limits::default(),
        ),
        Code::UnsupportedFormat,
        "/format",
    )?;
    let value: Value = serde_json::from_str(GOLDEN)?;
    assert!(schema()?.is_valid(&value));
    assert_eq!(recipe, decode_value(&value)??);
    assert_eq!(recipe.encode()?, GOLDEN.as_bytes());
    assert_eq!(recipe.encode()?, canonical_json_bytes(&value)?);
    assert_eq!(
        recipe
            .steps
            .iter()
            .map(|s| (s.language, s.pillar, s.tool.driver))
            .collect::<Vec<_>>(),
        [
            (C, StaticAnalysis, Cppcheck),
            (C, ModelCheck, Cbmc),
            (Cpp, Test, CTest),
            (Cpp, StaticAnalysis, ClangTidy),
            (Rust, Test, CargoNextest),
            (Rust, ModelCheck, Kani),
            (Rust, Prover, Lean)
        ]
    );
    let mut originals: Vec<_> = recipe
        .steps
        .iter()
        .flat_map(|s| {
            s.inputs
                .iter()
                .chain(s.outputs.iter().filter_map(|o| o.recorded.as_ref()))
        })
        .cloned()
        .collect();
    originals.sort_by(|a, b| a.key.cmp(&b.key));
    originals.dedup();
    assert_eq!(
        recipe.all_bindings()?.into_values().collect::<Vec<_>>(),
        originals
    );
    let inventory = inventory_bytes(&originals, &Limits::default())?;
    assert_eq!(recipe.inventory.byte_len, u64::try_from(inventory.len())?);
    assert_eq!(recipe.inventory.sha256, sha256_hex(&inventory));
    Ok(())
}

/// Verifies: FND-07-1.
#[test]
fn driver_names_and_modes_are_stable() -> Result {
    use ProjectOnboardingMode::{ExternalOverlay, Greenfield, Migrated};
    use VerifierDriver::{
        CTest, CargoNextest, CargoTest, Cbmc, ClangTidy, Clippy, Cppcheck, CustomPinned, FramaCWp,
        GTest, Kani, Lean, Miri, Z3,
    };
    let schema = schema()?;
    let mut recipe = recipe()?;
    for (mode, name) in [
        (Greenfield, "greenfield"),
        (Migrated, "migrated"),
        (ExternalOverlay, "external_overlay"),
    ] {
        recipe.onboarding_mode = mode;
        assert_eq!(serde_json::to_value(mode)?, name);
        assert!(schema.is_valid(&serde_json::to_value(&recipe)?));
        assert_eq!(
            VerificationRecipe::decode(&recipe.encode()?, &Limits::default())?,
            recipe
        );
    }
    for (driver, name) in [
        (CargoNextest, "cargo-nextest"),
        (CargoTest, "cargo-test"),
        (CTest, "ctest"),
        (GTest, "gtest"),
        (Clippy, "clippy"),
        (Miri, "miri"),
        (ClangTidy, "clang-tidy"),
        (Cppcheck, "cppcheck"),
        (Kani, "kani"),
        (Cbmc, "cbmc"),
        (FramaCWp, "frama-c-wp"),
        (Lean, "lean"),
        (Z3, "z3"),
        (CustomPinned, "custom-pinned"),
    ] {
        let step = recipe.steps.first_mut().ok_or("missing step")?;
        step.language = VerificationLanguage::Polyglot;
        step.tool.driver = driver;
        step.tool.executable_sha256 = Some(sha256_hex(b"binary"));
        let value = serde_json::to_value(&recipe)?;
        assert_eq!(value.pointer("/steps/0/tool/driver"), Some(&json!(name)));
        assert!(schema.is_valid(&value), "{name}");
        assert_eq!(decode_value(&value)??, recipe);
    }
    Ok(())
}

/// Verifies: FND-07-2.
#[test]
fn byte_and_json_limits_are_inclusive() -> Result {
    let mut limits = Limits::default();
    let mut bytes = GOLDEN.as_bytes().to_vec();
    let cap = "/limits/verification/max_recipe_bytes";
    for n in [
        MAX_VERIFICATION_RECIPE_BYTES - 1,
        MAX_VERIFICATION_RECIPE_BYTES,
    ] {
        bytes.resize(n, b' ');
        VerificationRecipe::decode(&bytes, &limits)?;
    }
    bytes.push(b' ');
    refused(
        VerificationRecipe::decode(&bytes, &limits),
        Code::Limit,
        cap,
    )?;
    limits.json.max_bytes = GOLDEN.len();
    VerificationRecipe::decode(GOLDEN.as_bytes(), &limits)?;
    limits.json.max_bytes -= 1;
    refused(
        VerificationRecipe::decode(GOLDEN.as_bytes(), &limits),
        Code::Limit,
        "/limits/json/max_bytes",
    )?;

    for parameter in [
        "max_nodes",
        "max_depth",
        "max_string_bytes",
        "max_container_entries",
    ] {
        let mut limits = Limits::default();
        match parameter {
            "max_nodes" => limits.json.max_nodes = 1,
            "max_depth" => limits.json.max_depth = 2,
            "max_string_bytes" => limits.json.max_string_bytes = 16,
            _ => limits.json.max_container_entries = 4,
        }
        let err = VerificationRecipe::decode(GOLDEN.as_bytes(), &limits)
            .err()
            .ok_or(parameter)?;
        assert_eq!(err.code, Code::Limit);
        assert_eq!(err.next, Action::SelectLess);
        assert_eq!(err.pointer, format!("/limits/json/{parameter}"));
    }
    let mut recipe = recipe()?;
    // Escaping doubles the quotes, crossing 1 MiB despite individually valid argv tokens.
    recipe.steps.first_mut().ok_or("missing tool")?.tool.args = vec!["\"".repeat(4096); MAX_ARGV];
    refused(recipe.validate(), Code::Limit, cap)?;
    refused(recipe.encode(), Code::Limit, cap)?;
    Ok(())
}

/// Verifies: FND-07-2.
#[test]
fn container_limit_precedes_typed_decoding() -> Result {
    let at = "/steps/0/requirements";
    let mut ids: Vec<_> = (0..1024).map(|i| json!(format!("REQ-{i}"))).collect();
    decode_value(&change(at, json!(ids))?)??;
    for extra in [json!("REQ-1024"), Value::Null] {
        ids.push(extra);
        assert_eq!(
            decode_value(&change(at, json!(ids))?)?,
            Err(Refusal::limit(
                "json/max_container_entries",
                None,
                "/steps/0/requirements/1024",
            ))
        );
    }
    Ok(())
}

/// Verifies: FND-07-2.
#[test]
fn closed_shapes_reject_ambiguous_values() -> Result {
    for (input, at) in [
        (r#"{"id":"a","\u0069d":"b"}"#, "/id"),
        (
            r#"{"steps":[{"tool":{"args":[],"args":[]}}]}"#,
            "/steps/0/tool/args",
        ),
        (
            r#"{"steps":[{"private/~1":true,"private/~1":false}]}"#,
            "/steps/0",
        ),
    ] {
        refused(
            VerificationRecipe::decode(input.as_bytes(), &Limits::default()),
            Code::MalformedInput,
            at,
        )?;
    }
    let validator = schema()?;
    for at in [
        "",
        "/authority",
        "/inventory",
        "/steps/0",
        "/steps/0/tool",
        "/steps/1/formal",
        "/steps/0/inputs/0",
        "/steps/2/outputs/0",
        "/steps/2/outputs/0/recorded",
    ] {
        let mut value: Value = serde_json::from_str(GOLDEN)?;
        value
            .pointer_mut(at)
            .and_then(Value::as_object_mut)
            .ok_or("missing object")?
            .insert("private/~1".into(), json!("secret"));
        assert!(!validator.is_valid(&value));
        refused(decode_value(&value)?, Code::MalformedInput, at)?;
    }
    for (at, replacement) in [
        ("/authority", json!([false, false, false])),
        ("/steps/1/formal", json!([true, true, false, false, 8])),
        ("/steps/1/formal/unwind_bound", json!(0)),
        ("/steps/5/tool/version", Value::Null),
        ("/steps/2/outputs/0/recorded", Value::Null),
        ("/steps/0/tool/driver", json!({"cppcheck": null})),
        ("/steps/0/tool/timeout_seconds", json!(0)),
        ("/steps/0/inputs/0", json!([1, "k", "a".repeat(64)])),
        ("/steps/0/pillar", json!("static-analysis")),
        ("/steps/0/strength", json!("v2")),
        ("/steps/0/language", json!("C")),
        ("/onboarding_mode", json!("external-overlay")),
        ("/guidelines_policy_sha256", json!("A".repeat(64))),
        ("/revision", json!(0)),
        ("/inventory/format", json!("critx.plan/1")),
        ("/id", json!("..")),
        ("/steps/0/title", json!(" ")),
        ("/steps/0/requirements/0", json!("bad id")),
        ("/steps/0/outputs/0/role", json!("")),
        ("/steps/0/outputs/0/reader", json!("bad reader")),
        ("/steps/0/outputs/0/output_relpath", json!("../escape")),
        ("/steps/0/outputs", json!([])),
        ("/steps", json!([])),
    ] {
        let value = change(at, replacement)?;
        assert!(!validator.is_valid(&value), "{at}");
        assert!(decode_value(&value)?.is_err(), "{at}");
    }
    refused(
        decode_value(&change("/format", json!("critx.verification-recipe/2"))?)?,
        Code::UnsupportedFormat,
        "/format",
    )?;
    for spelling in ["1.0", "1e0", "18446744073709551616"] {
        let input = GOLDEN.replace(r#""revision":1"#, &format!(r#""revision":{spelling}"#));
        refused(
            VerificationRecipe::decode(input.as_bytes(), &Limits::default()),
            Code::MalformedInput,
            "/revision",
        )?;
    }
    Ok(())
}

/// Verifies: FND-07-3.
#[test]
fn invocations_are_literal_bounded_and_pinned() -> Result {
    let validator = schema()?;
    for name in [
        "",
        " ",
        "..",
        "../tool",
        "a..b",
        "bin/cc",
        r"bin\cc",
        "$HOME",
        "tool|sh",
        "x;exit",
        "x\0",
        "x\n",
        "a b",
        &"a".repeat(129),
    ] {
        let v = change("/steps/0/tool/executable", json!(name))?;
        assert!(!validator.is_valid(&v), "{name:?}");
        refused(
            decode_value(&v)?,
            Code::MalformedInput,
            "/steps/0/tool/executable",
        )?;
    }
    for env in [
        json!(["Z", "A"]),
        json!(["A", "A"]),
        json!(["1PATH"]),
        json!(["Name"]),
        json!(["Ü"]),
        json!(["A=B"]),
        json!([""]),
    ] {
        assert!(decode_value(&change("/steps/0/tool/env_allowlist", env)?)?.is_err());
    }
    for arg in ["\0", "in\nout", "\u{0085}", &"é".repeat(2049)] {
        refused(
            decode_value(&change("/steps/0/tool/args", json!([arg]))?)?,
            Code::MalformedInput,
            "/steps/0/tool/args/0",
        )?;
    }
    let mut recipe = recipe()?;
    let tool = &mut recipe.steps.first_mut().ok_or("missing tool")?.tool;
    tool.args = vec!["a b".into(), "$name;*.rs".into(), "é".repeat(2048)];
    tool.driver = VerifierDriver::CustomPinned;
    assert!(!validator.is_valid(&serde_json::to_value(&recipe)?));
    refused(
        recipe.validate(),
        Code::InvalidRelationship,
        "/steps/0/tool/executable_sha256",
    )?;
    reject_constructed(&recipe)?;
    let tool = &mut recipe.steps.first_mut().ok_or("missing tool")?.tool;
    tool.executable_sha256 = Some(sha256_hex(b"binary"));
    tool.executable = "c++".into();
    assert_eq!(
        VerificationRecipe::decode(&recipe.encode()?, &Limits::default())?,
        recipe
    );
    Ok(())
}

/// Verifies: FND-07-3.
#[test]
fn collection_ceilings_apply_to_constructed_and_decoded_recipes() -> Result {
    let mut base = recipe()?;
    base.steps.truncate(1);
    let step = base.steps.first().ok_or("missing step")?;
    for (count, field) in [
        (MAX_STEPS, "steps"),
        (MAX_ARGV, "args"),
        (MAX_ENV, "env"),
        (MAX_BINDINGS_PER_STEP, "inputs"),
        (MAX_BINDINGS_PER_STEP, "outputs"),
        (MAX_BINDINGS_PER_STEP, "requirements"),
    ] {
        for n in [count - 1, count, count + 1] {
            let mut r = base.clone();
            let first = r.steps.first_mut().ok_or("missing step")?;
            match field {
                "steps" => {
                    r.steps = (0..n)
                        .map(|i| {
                            let mut s = step.clone();
                            s.id = format!("s{i}");
                            s
                        })
                        .collect();
                }
                "args" => first.tool.args = vec!["a".into(); n],
                "env" => first.tool.env_allowlist = (0..n).map(|i| format!("VAR_{i:03}")).collect(),
                "inputs" => {
                    first.inputs = (0..n)
                        .map(|i| Ok(Bytes::of(Key::parse(&format!("source/{i:04}"))?, b"x")))
                        .collect::<Result<Vec<_>>>()?;
                }
                "outputs" => {
                    let output = step.outputs.first().ok_or("missing output")?;
                    first.outputs = (0..n)
                        .map(|i| {
                            let mut o = output.clone();
                            o.role = format!("role{i}");
                            o.output_relpath = Key::parse(&format!("out/{i}"))?;
                            Ok(o)
                        })
                        .collect::<Result<Vec<_>>>()?;
                }
                _ => first.requirements = (0..n).map(|i| format!("REQ-{i}")).collect(),
            }
            if n > MAX_BINDINGS_PER_STEP {
                let at = format!("/steps/0/{field}");
                assert_eq!(
                    constructed_error(&r)?,
                    Refusal::limit("verification/max_bindings_per_step", None, &at)
                );
                assert_eq!(
                    decode_value(&serde_json::to_value(&r)?)?,
                    Err(Refusal::limit(
                        "json/max_container_entries",
                        None,
                        format!("{at}/{MAX_BINDINGS_PER_STEP}")
                    ))
                );
            } else if n > count {
                reject_constructed(&r)?;
            } else {
                assert_eq!(
                    VerificationRecipe::decode(&r.encode()?, &Limits::default())?,
                    r
                );
                if n == count && field == "inputs" {
                    r.steps
                        .first_mut()
                        .and_then(|s| s.outputs.first_mut())
                        .ok_or("missing output")?
                        .recorded = Some(Bytes::of(Key::parse("old")?, b"x"));
                    reject_constructed(&r)?;
                }
            }
        }
    }
    Ok(())
}

/// Verifies: FND-07-3.
#[test]
fn step_roles_and_originals_are_unambiguous() -> Result {
    let base = recipe()?;
    let first = base.steps.first().ok_or("missing step")?;
    let input = first.inputs.first().ok_or("missing input")?;
    let output = first.outputs.first().ok_or("missing output")?;
    let mut duplicate_step = base.clone();
    duplicate_step.steps.push(first.clone());
    reject_constructed(&duplicate_step)?;
    for extra in [input.clone(), Bytes::of(Key::parse("a")?, b"a")] {
        let mut r = base.clone();
        r.steps
            .first_mut()
            .ok_or("missing step")?
            .inputs
            .push(extra);
        reject_constructed(&r)?;
    }
    let mut other_path = output.clone();
    other_path.output_relpath = Key::parse("out/other.xml")?;
    let mut other_role = output.clone();
    other_role.role = "other".into();
    for extra in [other_path, other_role] {
        let mut r = base.clone();
        r.steps
            .first_mut()
            .ok_or("missing step")?
            .outputs
            .push(extra);
        reject_constructed(&r)?;
    }
    for (at, replacement) in [
        ("/steps/1/inputs/0/byte_len", json!(0)),
        ("/steps/1/inputs/0/sha256", json!("0".repeat(64))),
        ("/steps/2/outputs/0/recorded/key", json!(input.key)),
        ("/steps/0/inputs/0/key", json!(base.inventory.key)),
        ("/steps/0/outputs/0/output_relpath", json!("out/NUL.txt")),
    ] {
        let value = change(at, replacement)?;
        assert!(decode_value(&value)?.is_err(), "{at}");
    }
    Ok(())
}

/// Verifies: FND-07-4.
#[test]
fn formal_steps_require_matching_strength_and_obligations() -> Result {
    use VerificationStrength::{V1, V2, V3, V4, V5};
    let validator = schema()?;
    let base = recipe()?;
    let obligations = base
        .steps
        .iter()
        .find_map(|s| s.formal.clone())
        .ok_or("missing obligations")?;
    for (pillar, allowed) in [
        (VerificationPillar::ModelCheck, &[V4, V5][..]),
        (VerificationPillar::Prover, &[V5][..]),
    ] {
        for strength in [V1, V2, V3, V4, V5] {
            let mut r = base.clone();
            let step = r
                .steps
                .iter_mut()
                .find(|s| s.pillar == pillar)
                .ok_or("missing pillar")?;
            step.strength = strength;
            let value = serde_json::to_value(&r)?;
            assert_eq!(validator.is_valid(&value), allowed.contains(&strength));
            assert_eq!(decode_value(&value)?.is_ok(), allowed.contains(&strength));
            r.steps
                .iter_mut()
                .find(|s| s.pillar == pillar)
                .ok_or("missing pillar")?
                .formal = None;
            assert!(!validator.is_valid(&serde_json::to_value(&r)?));
            reject_constructed(&r)?;
        }
    }
    let mut r = base;
    r.steps.first_mut().ok_or("missing step")?.formal = Some(obligations);
    reject_constructed(&r)?;
    Ok(())
}

/// Verifies: FND-07-4.
#[test]
fn no_recipe_can_assert_authority() -> Result {
    assert!(decode_value(&change("/authority", json!([false, false, false]))?)?.is_err());
    let validator = schema()?;
    for flag in ["executed", "certified", "authorized"] {
        let mut r = recipe()?;
        match flag {
            "executed" => r.authority.executed = true,
            "certified" => r.authority.certified = true,
            _ => r.authority.authorized = true,
        }
        let mut value = serde_json::to_value(&r)?;
        assert!(!validator.is_valid(&value));
        refused(r.validate(), Code::InvalidRelationship, "/authority")?;
        reject_constructed(&r)?;
        refused(
            decode_value(&value)?,
            Code::InvalidRelationship,
            "/authority",
        )?;
        value
            .get_mut("authority")
            .and_then(Value::as_object_mut)
            .ok_or("missing authority")?
            .remove(flag);
        assert!(!validator.is_valid(&value));
        refused(
            decode_value(&value)?,
            Code::MalformedInput,
            &format!("/authority/{flag}"),
        )?;
    }
    Ok(())
}

/// Verifies: FND-07-5.
#[test]
fn replay_requires_all_five_observations() -> Result {
    for facts in 0_u8..32 {
        let [inputs, tool, complete, formal, parity] =
            [1_u8, 2, 4, 8, 16].map(|mask| facts & mask != 0);
        let verdict = admit_replay_step(inputs, tool, complete, formal, parity);
        assert_eq!(verdict == ReplayVerdict::Pass, facts == 31);
    }
    let r = recipe()?;
    let claim = r
        .steps
        .iter()
        .flat_map(|s| &s.outputs)
        .find_map(|o| o.recorded.as_ref())
        .ok_or("missing recorded report")?;
    let original = Bytes::of(claim.key.clone(), b"<testsuites tests=\"1\"/>\n");
    let changed = Bytes::of(claim.key.clone(), b"<testsuites tests=\"0\"/>\n");
    assert_eq!(&original, claim);
    assert_eq!(changed.byte_len, claim.byte_len);
    assert_eq!(
        admit_replay_step(true, true, true, true, &changed == claim),
        ReplayVerdict::ParityMismatch
    );
    Ok(())
}
