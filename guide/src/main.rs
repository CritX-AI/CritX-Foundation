//! Assemble a fresh, self-contained ReGen project from selected Foundation originals.
mod catalog;
mod claims;
#[cfg(test)]
mod formalization_tests;

use std::{
    env,
    fmt::Write,
    fs,
    io::{self, Write as _},
    path::Path,
    process::{Command, ExitCode, Stdio},
};

use catalog::FileRecord;
use critx_protocol::checks::ProofReceipt;
use critx_wire::{Limits, ReleaseBinding, canonical_json_bytes};
use serde_json::json;

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;

fn stage_io<T>(result: io::Result<T>, operation: &str, file: &str) -> Result<T> {
    result.map_err(|error| {
        format!("stage: cannot {operation} {file}: {error}; check the source, permissions and free space").into()
    })
}

fn find<'a>(files: &'a [FileRecord], id: &str) -> Result<&'a FileRecord> {
    files
        .iter()
        .find(|f| f.id == id)
        .ok_or_else(|| format!("missing guide selection {id}; restore the catalog entry").into())
}

fn byte_count(n: u64) -> impl std::fmt::Display {
    std::fmt::from_fn(move |f| write!(f, "{n} byte{}", if n == 1 { "" } else { "s" }))
}

fn record(file: &FileRecord, files: &[FileRecord]) -> Result<String> {
    let mut md = format!(
        "# {}\n\n{}: `{}`\n\n[Raw text](../originals/{}) ({})\n\nSHA-256: `{}`\n",
        file.name(),
        file.group,
        file.path,
        file.id,
        byte_count(file.text.len() as u64),
        file.digest
    );
    if !file.links.is_empty() {
        md.push_str("\n## Bindings\n\n| Field | Key | Bytes |\n| --- | --- | --- |\n");
        for edge in &file.links {
            let key = if let Some(target) = &edge.target {
                format!("[`{}`]({target}.md)", edge.key)
            } else {
                format!("`{}`", edge.key)
            };
            let status = match edge.state {
                "Match" => "Match",
                "Stale" => "**Stale**",
                _ => "**Missing**",
            };
            writeln!(md, "| `{}` | {key} | {status} |", edge.field)?;
        }
        md.push_str("\n[How the guide checks bindings](catalog.md)\n");
    }
    for (state, heading) in [
        ("Match", "Cited by"),
        ("Stale", "Stale same-key references"),
    ] {
        let incoming = files.iter().filter(|other| {
            other
                .links
                .iter()
                .any(|e| e.state == state && e.target.as_ref() == Some(&file.id))
        });
        for (index, other) in incoming.enumerate() {
            if index == 0 {
                writeln!(md, "\n## {heading}\n")?;
            }
            writeln!(md, "- {} ({})", other.link(), other.group)?;
        }
    }
    match file.id.as_str() {
        "file-native-v2" => {
            md.push_str("\n[Compare the embedded payload with proof.json](proof.md)\n")
        }
        "file-target-measurement" | "file-instrumentation-equivalence" => {
            md.push_str("\n[Check the campaign and trace evidence](proof.md)\n");
        }
        "file-proof" => md.push_str("\n[Inspect the native envelope](file-native-v2.md)\n"),
        "file-assurance-case" => md.push_str("\n[Explore the argument](assurance.md)\n"),
        _ => {}
    }
    if let Some(value) = &file.fields {
        write!(
            md,
            "\n## Decoded fields\n\nUse the original for byte comparisons. This view normalizes JSON spelling and whitespace.\n\n```json\n{}\n```\n",
            serde_json::to_string_pretty(value)?
        )?;
    } else {
        if file.text.contains("~~~~") {
            return Err(format!(
                "guide_fence: {} contains the source delimiter; choose a longer fence",
                file.path
            )
            .into());
        }
        write!(md, "\n## Text\n\n~~~~text\n{}\n~~~~\n", file.text)?;
    }
    // A byte view preserves line endings and escapes even in a file:// tab,
    // where browsers can ignore download attributes on local paths.
    md.push_str("\n## Original bytes\n\nHexadecimal, in file order. Without scripting, save the raw text link to keep the original bytes.\n\n```text\n");
    for byte in file.text.as_bytes() {
        write!(md, "{byte:02x}")?;
    }
    md.push_str("\n```\n");
    Ok(md)
}

fn verbatim_file(title: &str, path: &str, text: &str) -> String {
    let mut fence = "```".to_owned();
    while text.contains(&fence) {
        fence.push('`');
    }
    let trailing = if text.ends_with('\n') { "" } else { "\n" };
    format!(
        "# {title}\n\nVerbatim rendering of text file `{path}`.\n\n{fence}text\n{text}{trailing}{fence}\n"
    )
}

fn catalog(files: &[FileRecord]) -> Result<String> {
    let mut out = String::new();
    let mut group = "";
    for file in files {
        if group != file.group {
            group = file.group;
            writeln!(
                out,
                "\n## {group}\n\n| File | Bytes | SHA-256 prefix |\n| --- | ---: | --- |"
            )?;
        }
        writeln!(
            out,
            "| {} | {} | `{:.12}` |",
            file.link(),
            file.text.len(),
            file.digest.as_str()
        )?;
    }
    Ok(out)
}

#[cfg(test)]
fn gaps(files: &[FileRecord]) -> Result<String> {
    let mut out = String::new();
    for state in ["Stale", "Missing"] {
        writeln!(out, "\n## {state}\n")?;
        let mut count = 0;
        for file in files {
            for edge in file.links.iter().filter(|e| e.state == state) {
                count += 1;
                write!(
                    out,
                    "- {} at `{}` expects `{}`",
                    file.link(),
                    edge.field,
                    edge.key
                )?;
                if let Some(n) = edge.length {
                    write!(out, " ({})", byte_count(n))?;
                }
                if let Some(target) = &edge.target {
                    let actual = find(files, target)?;
                    write!(
                        out,
                        "; compare {} ({})",
                        actual.link(),
                        byte_count(actual.text.len() as u64)
                    )?;
                }
                out.push_str(".\n");
            }
        }
        if count == 0 {
            out.push_str("No such bindings in this selection.\n");
        }
    }
    Ok(out)
}

fn comparison(files: &[FileRecord]) -> Result<String> {
    let literal = find(files, "file-literal")?;
    let escaped = find(files, "file-escaped")?;
    let canonical = find(files, "file-canonical")?;
    let value = literal.fields.as_ref().ok_or("expected JSON")?;
    if literal.fields != escaped.fields
        || literal.text.len() != escaped.text.len()
        || literal.digest == escaped.digest
        || canonical_json_bytes(value)? != canonical.text.as_bytes()
    {
        return Err("byte_example: restore the distinct equal-length originals and their common canonical JSON".into());
    }
    let mut md = String::from("| Original | Bytes | JSON spelling |\n| --- | ---: | --- |\n");
    for file in [literal, escaped] {
        if file.text.contains(['`', '|', '\n', '\r']) {
            return Err("byte_example: restore single-line fixture spelling".into());
        }
        writeln!(
            md,
            "| {} | {} | `{}` |",
            file.link(),
            file.text.len(),
            file.text
        )?;
    }
    let offset = literal
        .text
        .bytes()
        .zip(escaped.text.bytes())
        .position(|(a, b)| a != b)
        .ok_or("expected different bytes")?;
    writeln!(
        md,
        "\nThe first difference is at byte offset **{offset}** (counting from zero). Both decode to {}. Compare the SHA-256 prefixes: `{:.12}` and `{:.12}`.",
        canonical.link(),
        literal.digest.as_str(),
        escaped.digest.as_str()
    )?;
    Ok(md)
}

fn graph(files: &[FileRecord], id: &str, title: &str, ids: &[&str]) -> Result<String> {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for &item_id in ids {
        let file = find(files, item_id)?;
        nodes.push(json!({
            "id": item_id,
            "label": file.name().trim_end_matches(".json"),
            "technical": format!("{}, {:.12}", byte_count(file.text.len() as u64), file.digest.as_str()),
        }));
        for edge in &file.links {
            if edge.state == "Match"
                && let Some(to) = &edge.target
                && ids.contains(&to.as_str())
            {
                let short_field = if edge.field.chars().count() <= 14 {
                    edge.field.as_str()
                } else {
                    edge.field.trim_start_matches('/')
                };
                let mut rel = serde_json::Map::from_iter([
                    ("id".into(), json!(format!("edge-{}", edges.len()))),
                    ("from".into(), json!(item_id)),
                    ("to".into(), json!(to)),
                ]);
                if !short_field.is_empty() && short_field.chars().count() <= 14 {
                    rel.insert("label".into(), json!(short_field));
                }
                edges.push(serde_json::Value::Object(rel));
            }
        }
    }
    let description = "Each record shows its byte count and SHA-256 prefix; arrows link each named field to its matching original.";
    let book = json!({
        "format": "regen.diagram/1",
        "id": format!("{id}-bindings"),
        "title": title,
        "description": description,
        "root": "records",
        "interactive": false,
        "views": [{
            "id": "records",
            "title": title,
            "description": description,
            "size": "fit",
            "layout": {"kind": "architecture", "direction": "down"},
            "nodes": nodes,
            "edges": edges,
        }]
    });
    Ok(format!("```regen-diagram\n{book}\n```\n"))
}

fn limits() -> String {
    let Limits {
        artifacts: a,
        json: j,
    } = Limits::default();
    format!(
        "| Budget | Inclusive maximum |\n| --- | ---: |\n| Files | {} |\n| Bytes per file | {} |\n| Total body bytes | {} |\n| Key bytes | {} |\n| Component bytes | {} |\n| JSON bytes | {} |\n| Depth | {} |\n| Nodes | {} |\n| Entries per container | {} |\n| Decoded string bytes | {} |\n",
        a.max_files,
        a.max_file_bytes,
        a.max_total_bytes,
        a.max_key_bytes,
        a.max_component_bytes,
        j.max_bytes,
        j.max_depth,
        j.max_nodes,
        j.max_container_entries,
        j.max_string_bytes
    )
}

fn proof(files: &[FileRecord]) -> Result<String> {
    let envelope = find(files, "file-native-v2")?;
    let receipt = find(files, "file-proof")?;
    let limits = Limits::default();
    ProofReceipt::decode_native(
        envelope.text.as_bytes(),
        &limits,
        ReleaseBinding::Independent,
        &[],
    )
    .map_err(|error| format!("proof_example: {}: {error}", envelope.path))?;
    let payload = envelope
        .fields
        .as_ref()
        .and_then(|v| v.get("payload"))
        .ok_or("missing payload")?;
    if Some(payload) != receipt.fields.as_ref() {
        return Err("proof_example: supply the matching standalone receipt".into());
    }
    Ok(format!(
        "The independent reader decoded {} with no optional capabilities. Its payload and {} have equal JSON values. The envelope is {} bytes; the separate receipt is {} bytes.\n",
        envelope.link(),
        receipt.link(),
        envelope.text.len(),
        receipt.text.len()
    ))
}

fn argument(stage: &Path, regen: &Path, case: &FileRecord) -> Result<String> {
    let id = case
        .fields
        .as_ref()
        .and_then(|v| v.pointer("/case/id"))
        .ok_or("assurance-case.json: restore the case identifier at /case/id")?;
    let set = json!({"format":"critx.assurance-set/1", "root":id, "cases":[{"id":id,"key":"assurance-case.json", "byte_len":case.text.len(),"sha256":case.digest}]});
    stage_io(
        fs::write(stage.join("set.json"), set.to_string()),
        "write",
        "set.json",
    )?;
    let status = Command::new(regen)
        .arg("gsn")
        .arg("--root")
        .arg(stage)
        .args([
            "--input",
            "set.json",
            "--source",
            "assurance-case.json=originals/file-assurance-case",
            "--output",
            "argument",
        ])
        .stdout(Stdio::null())
        .status()
        .map_err(|error| {
            format!("gsn: cannot run ReGen: {error}; check REGEN_BIN and its execute permission")
        })?;
    if !status.success() {
        return Err(
            format!("gsn: ReGen failed ({status}); check the case and ReGen diagnostics").into(),
        );
    }
    let book =
        catalog::read(&stage.join("argument/diagram-data.json"), 1024 * 1024).map_err(|error| {
            format!("gsn: argument/diagram-data.json: {error}; check the ReGen output")
        })?;
    Ok(format!("```regen-diagram\n{book}\n```\n"))
}

fn formalizations(stage: &Path, regen: &Path) -> Result<String> {
    let output = stage.join("formalizations");
    let status = Command::new(regen)
        .args([
            "formalizations",
            "--root",
            ".",
            "--spec",
            "guide/formalizations.json",
            "--output",
        ])
        .arg(&output)
        .stdout(Stdio::null())
        .status()
        .map_err(|error| {
            format!("formalizations: cannot run ReGen: {error}; check REGEN_BIN and its execute permission")
        })?;
    if !status.success() {
        return Err(format!(
            "formalizations: ReGen failed ({status}). Check support for formalizations and the diagnostics for guide/formalizations.json"
        )
        .into());
    }
    let md = catalog::read(&output.join("formalizations.md"), 1024 * 1024).map_err(|error| {
        format!("formalizations: cannot read formalizations.md: {error}; check the ReGen output")
    })?;
    if md.trim().is_empty() {
        return Err("formalizations: empty formalizations.md; check the ReGen output".into());
    }
    Ok(md)
}

fn prepare(stage: &Path, regen: &Path) -> Result<()> {
    let files = catalog::selection(Path::new("."))?;
    fs::create_dir(stage).map_err(|error| {
        let path = stage.to_string_lossy();
        let (prefix, rest) = path.split_at(path.floor_char_boundary(256));
        format!(
            "stage: cannot create {}{}: {error}; choose a fresh directory under an existing parent",
            prefix.escape_debug(),
            if rest.is_empty() { "" } else { "…" }
        )
    })?;
    assemble(stage, regen, &files).map_err(|error| {
        format!("{error}; discard the incomplete stage before building in a fresh directory").into()
    })
}

fn assemble(stage: &Path, regen: &Path, files: &[FileRecord]) -> Result<()> {
    for directory in [
        "originals",
        "pages",
        "shell/scripts",
        "shell/scss",
        "shell/templates",
    ] {
        stage_io(
            fs::create_dir_all(stage.join(directory)),
            "create",
            directory,
        )?;
    }
    for path in [
        "regen.project.json",
        "inventory.txt",
        "shell/library.json",
        "shell/bytes.svg",
        "shell/favicon.ico",
        "shell/r1-tile.svg",
        "shell/scripts/guide.js",
        "shell/scss/_tokens.scss",
        "shell/scss/guide.scss",
    ] {
        stage_io(
            fs::copy(Path::new("guide").join(path), stage.join(path)),
            "copy",
            path,
        )?;
    }
    let raw_tags = catalog::read(Path::new("guide/assurance-tags.json"), 16 * 1024)
        .map_err(|error| format!("stage: cannot read guide/assurance-tags.json: {error}"))?;
    let tag_map: claims::Tags =
        serde_json::from_value(critx_wire::parse_unique_json(raw_tags.as_bytes())?)
            .map_err(|error| format!("stage: invalid guide/assurance-tags.json: {error}"))?;
    let case = find(files, "file-assurance-case")?;
    let claims = claims::project(case, &tag_map)?;
    stage_io(
        fs::write(stage.join("claims.json"), serde_json::to_vec(&claims)?),
        "write",
        "claims.json",
    )?;
    let template = "shell/templates/page.html";
    let source = catalog::read(&Path::new("guide").join(template), 64 * 1024)?;
    stage_io(
        fs::write(
            stage.join(template),
            claims::template(&source, &claims, &tag_map)?,
        ),
        "write",
        template,
    )?;
    let mut pages = Vec::new();
    let mut page = |id: &str, slug: &str, title: &str, md: &str| -> Result<()> {
        let source = format!("pages/{id}.md");
        stage_io(fs::write(stage.join(&source), md), "write", &source)?;
        let mut entry = serde_json::Map::from_iter([
            ("id".into(), json!(id)),
            ("title".into(), json!(title)),
            ("source".into(), json!(source)),
            ("slug".into(), json!(slug)),
        ]);
        if let Some(assurance) = tag_map.get(id).filter(|tags| !tags.is_empty()) {
            entry.insert("assurance".into(), json!(assurance));
        }
        pages.push(entry);
        Ok(())
    };
    for (id, title) in [
        ("home", "Design philosophy and use cases"),
        ("assurance-driven-design", "Assurance-driven design"),
        ("compare", "Compare two files"),
        ("wire", "Inventories and packets"),
        ("limits", "Reader limits"),
        ("lifecycle", "Trace a decision"),
        ("review", "Check a review"),
        ("proof", "Examine verification and target evidence"),
        (
            "verification-strategy",
            "Verification strategy and formalizations",
        ),
        ("assurance", "Assurance case"),
        ("catalog", "All files"),
    ] {
        let path = format!("guide/{id}.md");
        page(
            id,
            if id == "home" { "" } else { id },
            title,
            &stage_io(fs::read_to_string(&path), "read", &path)?,
        )?;
    }
    for file in files {
        stage_io(
            fs::write(stage.join("originals").join(&file.id), &file.text),
            "copy",
            &file.path,
        )?;
        page(&file.id, &file.id, file.name(), &record(file, files)?)?;
    }
    for (id, slug, title, path) in [
        (
            "footer-notice-license",
            "footer-notices/license",
            "Sustainable Use License 1.0",
            "LICENSE",
        ),
        (
            "footer-notice-shell",
            "footer-notices/shell-notice",
            "Shell notice",
            "guide/shell/NOTICE.txt",
        ),
    ] {
        let text = catalog::read(Path::new(path), 64 * 1024)
            .map_err(|error| format!("stage: cannot read {path}: {error}; check the source"))?;
        let destination = path.strip_prefix("guide/").unwrap_or(path);
        stage_io(
            fs::write(stage.join(destination), &text),
            "write",
            destination,
        )?;
        page(id, slug, title, &verbatim_file(title, path, &text))?;
    }
    let mut includes = serde_json::Map::new();
    for (name, md) in [
        ("comparison", comparison(files)?),
        (
            "inventory",
            graph(
                files,
                "inventory",
                "Matching inventory bindings",
                &[
                    "file-inventory",
                    "file-literal-bytes",
                    "file-escaped-bytes",
                    "file-literal",
                    "file-escaped",
                ],
            )?,
        ),
        (
            "decision",
            graph(
                files,
                "decision",
                "From decision to verification inputs",
                &[
                    "file-decision",
                    "file-review",
                    "file-run",
                    "file-inputs",
                    "file-report",
                    "file-plan",
                    "file-profile",
                ],
            )?,
        ),
        ("proof", proof(files)?),
        ("limits", limits()),
        ("catalog", catalog(files)?),
        (
            "formalizations",
            claims::formalizations(&formalizations(stage, regen)?, &claims)?,
        ),
        ("case-overview", claims::overview(case, &claims)?),
        ("claims", claims::disclosure(case, files, &claims)?),
        ("argument", argument(stage, regen, case)?),
    ] {
        let source = format!("{name}.md");
        stage_io(fs::write(stage.join(&source), md), "write", &source)?;
        includes.insert(name.to_owned(), json!({"source":source}));
    }
    let items = files.iter().map(FileRecord::inventory).collect::<Vec<_>>();
    stage_io(
        fs::write(
            stage.join("inventory.json"),
            json!({"items":items}).to_string(),
        ),
        "write",
        "inventory.json",
    )?;
    let selection = json!({
        "format": "regen.guide-selection/1",
        "title": "CritX Foundation",
        "public_url": "https://critx.ai/foundation/",
        "pages": pages,
        "supplementary_roots": [],
        "excluded_components": [],
        "includes": includes
    });
    stage_io(
        fs::write(stage.join("guide-pages.json"), selection.to_string()),
        "write",
        "guide-pages.json",
    )
}

fn render(stage: &Path, regen: &Path) -> Result<()> {
    prepare(stage, regen)?;
    let status = Command::new(regen)
        .args(["run", "--root"])
        .arg(stage)
        .status()
        .map_err(|error| format!("render: cannot run ReGen: {error}"))?;
    if !status.success() {
        return Err(format!("render: ReGen failed ({status}), check its diagnostics").into());
    }
    Ok(())
}

fn run() -> Result<()> {
    const USAGE: &str = "usage: foundation-guide NEW_STAGE REGEN_BIN\n       foundation-guide --regen REGEN_BIN --output NEW_STAGE";
    let args: Vec<_> = env::args_os().skip(1).take(5).collect();
    let output = match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => USAGE,
        [flag] if flag == "--version" || flag == "-V" => {
            concat!("foundation-guide ", env!("CARGO_PKG_VERSION"))
        }
        [first, regen, second, stage] if first == "--regen" && second == "--output" => {
            return render(Path::new(stage), Path::new(regen));
        }
        [first, stage, second, regen] if first == "--output" && second == "--regen" => {
            return render(Path::new(stage), Path::new(regen));
        }
        [stage, regen]
            if !matches!(
                stage.to_str(),
                Some("--help" | "-h" | "--version" | "-V" | "--regen" | "--output")
            ) =>
        {
            return prepare(Path::new(stage), Path::new(regen));
        }
        _ => return Err(USAGE.into()),
    };
    let mut out = io::stdout().lock();
    writeln!(out, "{output}")
        .and_then(|()| out.flush())
        .map_err(|error| {
            format!("cannot write stdout: {error}; check the output destination").into()
        })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "foundation-guide: error: {error}");
            ExitCode::FAILURE
        }
    }
}
