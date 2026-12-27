//! Assemble a fresh, self-contained ReGen project from selected Foundation originals.
mod catalog;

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
        md.push_str("\n[How to read these comparisons](gaps.md)\n");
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

// The two small selections share a three-column grid. Only the layout is
// authored: the catalog decides which bindings exist and match.
fn graph(
    stage: &Path,
    files: &[FileRecord],
    name: &str,
    alt: &str,
    height: u16,
    nodes: &[(&str, u16, u16)],
) -> Result<String> {
    let mut svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="720" height="{height}" viewBox="0 0 720 {height}" role="img" aria-labelledby="title desc">
  <title id="title">Matching {name} bindings</title>
  <desc id="desc">Each record shows its byte count and SHA-256 prefix. Arrows point from the named field to the matching original.</desc>
  <style>
    text {{ font: 15px Arial, sans-serif; text-anchor: middle; fill: #141a21; }}
    rect {{ fill: #eceff3; stroke: #768596; stroke-width: 1.25; }}
    .name {{ font-size: 18px; font-weight: 700; }}
    .digest, .field {{ font: 14px Menlo, monospace; }}
    .field, marker path {{ fill: #0a5870; }}
    .flow {{ fill: none; stroke: #0a5870; stroke-width: 2; stroke-linejoin: round; marker-end: url(#arrow); }}
    @media (prefers-color-scheme: dark) {{
      text {{ fill: #f3f6fa; }}
      rect {{ fill: #151a21; stroke: #637283; }}
      .field, marker path {{ fill: #76ddff; }}
      .flow {{ stroke: #76ddff; }}
    }}
  </style>
  <defs>
    <marker id="arrow" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="10" refX="8" refY="5" orient="auto">
      <path d="M0 0 9 5 0 10Z"/>
    </marker>
  </defs>
"##
    );
    for &(id, x, y) in nodes {
        let file = find(files, id)?;
        writeln!(
            svg,
            r#"  <g transform="translate({x} {y})">
    <rect x="-97" width="194" height="86" rx="6"/>
    <text class="name" y="25">{}</text>
    <text y="49">{}</text>
    <text class="digest" y="71">SHA-256 {:.12}</text>
  </g>"#,
            file.name().trim_end_matches(".json"),
            byte_count(file.text.len() as u64),
            file.digest.as_str()
        )?;
        for edge in &file.links {
            if edge.state != "Match" {
                continue;
            }
            let Some(to) = edge.target.as_deref() else {
                continue;
            };
            if !nodes.iter().any(|&(target, _, _)| target == to) {
                continue;
            }
            // Route the arrow and place its JSON pointer clear of adjacent paths.
            let (path, label_x, label_y) = match (id, to) {
                ("file-inventory", "file-literal") => ("M300 101V140H172V180", 236, 131),
                ("file-inventory", "file-escaped") => ("M420 101V140H548V180", 484, 131),
                ("file-literal-bytes", "file-literal") => ("M68 101V180", 108, 146),
                ("file-escaped-bytes", "file-escaped") => ("M652 101V180", 612, 146),
                ("file-decision", "file-review") => ("M300 101V132H115V180", 232, 155),
                ("file-decision", "file-run") => ("M360 101V180", 476, 162),
                ("file-decision", "file-plan") => ("M420 101V132H605V180", 512, 122),
                ("file-run", "file-plan") => ("M458 225H506", 482, 216),
                ("file-run", "file-report") => ("M300 269V306H115V348", 208, 297),
                ("file-run", "file-inputs") => ("M360 269V348", 401, 293),
                ("file-inputs", "file-plan") => ("M420 349V313H532V270", 476, 335),
                ("file-plan", "file-profile") => ("M560 269V348", 637, 314),
                _ => return Err(format!("graph: missing route from {id} to {to}").into()),
            };
            let field = edge
                .field
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            writeln!(
                svg,
                r#"  <path class="flow" d="{path}"/>
  <text class="field" x="{label_x}" y="{label_y}">{field}</text>"#
            )?;
        }
    }
    svg.push_str("</svg>\n");
    let path = format!("diagrams/{name}-bindings.svg");
    stage_io(fs::write(stage.join(&path), svg), "write", &path)?;
    Ok(format!("![{alt}](../{path})\n"))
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

fn prepare(stage: &Path, regen: &Path) -> Result<()> {
    let files = catalog::selection()?;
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
        "diagrams",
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
        "diagrams/foundation-add-process.svg",
        "diagrams/foundation-add-system-split.svg",
        "diagrams/foundation-architecture.svg",
        "diagrams/lifecycle-views.svg",
        "diagrams/offline-evidence.svg",
        "diagrams/wire-admission.svg",
        "shell/library.json",
        "shell/bytes.svg",
        "shell/favicon.ico",
        "shell/r1-tile.svg",
        "shell/scripts/guide.js",
        "shell/scss/_tokens.scss",
        "shell/scss/guide.scss",
        "shell/templates/page.html",
    ] {
        stage_io(
            fs::copy(Path::new("guide").join(path), stage.join(path)),
            "copy",
            path,
        )?;
    }
    let raw_tags = catalog::read(Path::new("guide/assurance-tags.json"), 16 * 1024)
        .map_err(|error| format!("stage: cannot read guide/assurance-tags.json: {error}"))?;
    let tag_map: std::collections::BTreeMap<String, Vec<String>> =
        serde_json::from_value(critx_wire::parse_unique_json(raw_tags.as_bytes())?)
            .map_err(|error| format!("stage: invalid guide/assurance-tags.json: {error}"))?;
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
        ("assurance", "Assurance case"),
        ("gaps", "Evidence gaps"),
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
                stage,
                files,
                "inventory",
                "Record bindings from inventory.json, literal.bytes.json, and escaped.bytes.json to literal.json and escaped.json.",
                282,
                &[
                    ("file-inventory", 360, 14),
                    ("file-literal-bytes", 115, 14),
                    ("file-escaped-bytes", 605, 14),
                    ("file-literal", 115, 182),
                    ("file-escaped", 605, 182),
                ],
            )?,
        ),
        (
            "decision",
            graph(
                stage,
                files,
                "decision",
                "Lifecycle record bindings from decision.json to review.json, run.json, and plan.json, with run.json linking to report.json, inputs.json, and plan.json, inputs.json linking to plan.json, and plan.json linking to profile.json.",
                450,
                &[
                    ("file-decision", 360, 14),
                    ("file-review", 115, 182),
                    ("file-run", 360, 182),
                    ("file-plan", 605, 182),
                    ("file-report", 115, 350),
                    ("file-inputs", 360, 350),
                    ("file-profile", 605, 350),
                ],
            )?,
        ),
        ("proof", proof(files)?),
        ("limits", limits()),
        ("catalog", catalog(files)?),
        ("gaps", gaps(files)?),
        (
            "argument",
            argument(stage, regen, find(files, "file-assurance-case")?)?,
        ),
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
