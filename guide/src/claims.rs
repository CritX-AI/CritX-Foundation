//! Project the bounded case already decoded by the guide catalog.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

use serde::{Deserialize, Serialize};

use super::{FileRecord, Result, find};

#[derive(Deserialize, Serialize)]
pub(super) struct Claim<'a> {
    id: &'a str,
    kind: &'a str,
    statement: &'a str,
    #[serde(default)]
    defeated: bool,
    #[serde(skip_deserializing)]
    label: String,
    #[serde(skip)]
    index: usize,
}

#[derive(Deserialize)]
struct Link<'a> {
    kind: &'a str,
    from: &'a str,
    to: &'a str,
}

pub(super) type Claims<'a> = BTreeMap<&'a str, Claim<'a>>;
pub(super) type Tags = BTreeMap<String, Vec<String>>;

// Keep the full statement in the tooltip and index. End long menu labels
// at a word boundary within the first 100 characters.
fn label(statement: &str) -> String {
    let text = statement.trim();
    let sentence = text
        .split_once(". ")
        .map_or(text, |(first, _)| first)
        .trim_end_matches('.');
    let Some((end, _)) = sentence.char_indices().nth(100) else {
        return sentence.to_owned();
    };
    let (prefix, _) = sentence.split_at(end);
    let words = prefix
        .rsplit_once(char::is_whitespace)
        .map_or(prefix, |(words, _)| words);
    format!("{}…", words.trim_end_matches([',', '.', ';', ':']))
}

pub(super) fn project<'a>(case: &'a FileRecord, tags: &Tags) -> Result<Claims<'a>> {
    let nodes = case
        .fields
        .as_ref()
        .and_then(|v| v["nodes"].as_array())
        .ok_or("guide_claim: restore the nodes in assurance-case.json")?;
    let mut claims = BTreeMap::new();
    for (index, node) in nodes.iter().enumerate() {
        let mut claim = Claim::deserialize(node).map_err(|error| {
            format!("guide_claim: check assurance-case.json /nodes/{index}: {error}")
        })?;
        claim.index = index;
        claim.label = label(claim.statement);
        if claim.label.is_empty()
            || claim.id.is_empty()
            || !claim
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || claims.insert(claim.id, claim).is_some()
        {
            return Err(format!("guide_claim: give assurance-case.json /nodes/{index} a unique valid ID and a nonempty statement").into());
        }
    }
    for (page, ids) in tags {
        for id in ids {
            if !claims.contains_key(id.as_str()) {
                return Err(format!("guide_claim: guide/assurance-tags.json page {page:?} references {id:?}; select a node from assurance-case.json").into());
            }
        }
    }
    Ok(claims)
}

// ReGen 2.2 exposes project resources to inventory.txt but supplies a fixed
// shared object to guide shells. Stage the same text for that shell context.
pub(super) fn template(source: &str, claims: &Claims<'_>, tags: &Tags) -> Result<String> {
    const SLOT: &str = "{# staged claim text #}";
    let (start, end) = source
        .split_once(SLOT)
        .ok_or("guide_claim: restore the claim text slot in page.html")?;
    let mut out = start.to_owned();
    for id in tags.values().flatten().collect::<BTreeSet<_>>() {
        let claim = claims
            .get(id.as_str())
            .ok_or("guide_claim: missing tagged node")?;
        write!(out, r#"{{% if id == "{id}" %}}{{% if title %}}"#)?;
        html_text(&mut out, claim.kind)?;
        write!(out, " {id} — ")?;
        html_text(&mut out, claim.statement)?;
        out.push_str("{% else %}");
        if claim.defeated {
            out.push_str("Defeated challenge — ");
        }
        html_text(&mut out, &claim.label)?;
        out.push_str("{% endif %}{% endif %}");
    }
    out.push_str(end);
    Ok(out)
}

// Keep case text inert in both Tera source and quoted HTML attributes.
fn html_text(out: &mut String, text: &str) -> Result<()> {
    for ch in text.chars() {
        if matches!(ch, '&' | '<' | '>' | '"' | '{' | '}') {
            write!(out, "&#{};", u32::from(ch))?;
        } else {
            out.push(ch);
        }
    }
    Ok(())
}

// A statement is plain text, including inside Markdown tables.
fn cell(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if ch.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(if ch.is_whitespace() { ' ' } else { ch });
    }
    out
}

pub(super) fn overview(case: &FileRecord, claims: &Claims<'_>) -> Result<String> {
    let revision = case
        .fields
        .as_ref()
        .and_then(|v| v.pointer("/case/revision/number"))
        .and_then(serde_json::Value::as_u64)
        .ok_or("guide_claim: restore /case/revision/number in assurance-case.json")?;
    let count = claims.values().filter(|n| n.kind == "solution").count();
    Ok(format!(
        "Revision {revision} of {} links {count} solutions to design, test and proof records.\n",
        case.link()
    ))
}

pub(super) fn disclosure(
    case: &FileRecord,
    files: &[FileRecord],
    claims: &Claims<'_>,
) -> Result<String> {
    let data = case
        .fields
        .as_ref()
        .ok_or("guide_claim: restore assurance-case.json")?;
    let links = Vec::<Link<'_>>::deserialize(&data["links"])?;
    let mut out = String::from(
        "<details>\n<summary>Claims, defeated challenges and supporting records</summary>\n\n| Node | Claim or challenge | Support or rebuttal |\n| --- | --- | --- |\n",
    );
    // Keep case order so each counterclaim follows the goal it challenges.
    let mut goals: Vec<_> = claims.values().filter(|n| n.kind == "goal").collect();
    goals.sort_by_key(|n| n.index);
    for claim in goals {
        let mut support = Vec::new();
        for link in &links {
            let id = if claim.defeated && link.kind == "challenges" && link.to == claim.id {
                link.from
            } else if !claim.defeated && link.kind == "supported_by" && link.from == claim.id {
                link.to
            } else {
                continue;
            };
            let target = claims
                .get(id)
                .ok_or("guide_claim: restore the missing link endpoint in assurance-case.json")?;
            if target.kind == "solution" {
                let pointer = format!("/nodes/{}/evidence", target.index);
                let record = case.links.iter()
                    .find(|edge| edge.field == pointer && edge.state == "Match")
                    .and_then(|edge| edge.target.as_deref())
                    .ok_or_else(|| {
                        format!("guide_claim: restore the bound original for {pointer} in assurance-case.json")
                    })?;
                let file = find(files, record)?;
                let mut reference = format!("[{id} — {}]({record}.md)", file.name());
                if claim.defeated {
                    write!(reference, " {}", cell(target.statement))?;
                }
                support.push(reference);
            } else {
                support.push(format!("[{id}](file-assurance-case.md)"));
            }
        }
        let status = if claim.defeated { "Defeated " } else { "" };
        writeln!(
            out,
            "| {status}`{}` | {} | {} |",
            claim.id,
            cell(claim.statement),
            support.join(", ")
        )?;
    }
    out.push_str("\n</details>\n");
    Ok(out)
}

// ReGen appends case references to the source and criteria line of each unit.
pub(super) fn formalizations(md: &str, claims: &Claims<'_>) -> Result<String> {
    let mut out = String::new();
    for line in md.lines() {
        // The source inventory also includes harnesses and models without recorded verdicts.
        if let Some(counts) = line.strip_prefix("<summary>Verified properties (") {
            writeln!(out, "<summary>Sources and results ({counts}")?;
            continue;
        }
        if !line.starts_with("Protocol, ") && !line.starts_with("Wire, ") {
            writeln!(out, "{line}")?;
            continue;
        }
        let mut rows = String::new();
        let mut sources = Vec::new();
        for item in line.split(", ") {
            if let Some(claim) = item
                .strip_prefix('`')
                .and_then(|s| s.strip_suffix('`'))
                .and_then(|id| claims.get(id))
            {
                writeln!(rows, "| `{}` | {} |", claim.id, cell(claim.statement))?;
            } else {
                sources.push(item);
            }
        }
        writeln!(out, "{}", sources.join(", "))?;
        if !rows.is_empty() {
            writeln!(
                out,
                "\n<details>\n<summary>Assurance case references</summary>\n\n| [Node](assurance.md) | Statement |\n| --- | --- |\n{rows}\n</details>"
            )?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog;
    use std::path::Path;

    #[test]
    fn case_projects_titles_statements_and_defeating_evidence() -> Result<()> {
        let files = catalog::selection(Path::new(".."))?;
        let case = find(&files, "file-assurance-case")?;
        let tags =
            serde_json::from_str(&catalog::read(Path::new("assurance-tags.json"), 16 * 1024)?)?;
        let claims = project(case, &tags)?;
        let fields = case.fields.as_ref().ok_or("case fields")?;
        let nodes = fields["nodes"].as_array().ok_or("case nodes")?;
        assert!(!nodes.is_empty());
        assert_eq!(claims.len(), nodes.len());
        let revision = fields.pointer("/case/revision/number").ok_or("revision")?;
        let solutions = nodes.iter().filter(|n| n["kind"] == "solution").count();
        assert!(overview(case, &claims)?.starts_with(&format!(
            "Revision {revision} of [assurance-case.json](file-assurance-case.md) links {solutions} solutions"
        )));
        for node in nodes {
            let claim = claims
                .get(node["id"].as_str().ok_or("ID")?)
                .ok_or("claim")?;
            assert_eq!(claim.statement, node["statement"]);
            assert_eq!(claim.kind, node["kind"]);
            assert!(!claim.label.ends_with('.'));
        }
        assert_eq!(
            label("Support on the host. Further conditions."),
            "Support on the host"
        );
        let long = format!("{} in staging.", "é".repeat(98));
        assert_eq!(label(&long), format!("{}…", "é".repeat(98)));
        let goal = claims.get("G21").ok_or("ADD goal")?;
        assert_eq!(
            goal.label,
            "The FND-06 reader admits critx.add-bundle/2 within 1 MiB"
        );
        let staged = template("{# staged claim text #}", &claims, &tags)?;
        assert_eq!(staged.matches(r#"{% if id == "G21" %}"#).count(), 1);
        assert!(staged.contains(goal.statement));
        assert!(staged.contains("Defeated challenge — The ADD reader"));
        let table = disclosure(case, &files, &claims)?;
        let challenge = table
            .lines()
            .find(|line| line.starts_with("| Defeated `CG5`"))
            .ok_or("ADD challenge")?;
        assert!(challenge.contains("[Sn19 — add_bundle.rs](file-add-bundle-rs.md)"));
        assert!(!challenge.contains("Sn20"));
        let unit = formalizations("Protocol, `FND-06-5`, `G21`\n", &claims)?;
        assert!(unit.starts_with("Protocol, `FND-06-5`\n\n<details>"));
        assert!(unit.contains(&cell(goal.statement)));
        Ok(())
    }

    #[test]
    fn unknown_tags_fail_even_on_unselected_pages() -> Result<()> {
        let files = catalog::selection(Path::new(".."))?;
        let case = find(&files, "file-assurance-case")?;
        let tags = Tags::from([("unused".into(), vec!["G1".into(), "absent".into()])]);
        let error = project(case, &tags)
            .err()
            .ok_or("unknown tag accepted")?
            .to_string();
        assert!(error.contains("unused") && error.contains("absent"));
        Ok(())
    }
}
