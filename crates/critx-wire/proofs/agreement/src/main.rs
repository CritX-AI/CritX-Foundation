//! Compare the kernels of the production crate `critx-wire`
//! (`critx_wire::kernel`) with the decision tables the Lean model prints
//! (`../lean/Conformance.lean`).
//!
//! Usage: `critx-wire-revision-agreement TABLE.tsv`. Each line is `kind<TAB>input<TAB>expected`.
//! Exit 0 for the complete pinned stream with no disagreements. Exit 1 on any
//! population mismatch, disagreement, unknown kind or malformed row. Exit 2
//! on usage or I/O errors. Agreement covers only the enumerated domains.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::ExitCode;

use critx_wire::kernel::Sha256;
use critx_wire::kernel::citation::{
    Binding, Citation, ContractBinding, ReaderSelection, RecordBinding, ResultIdentity,
    ValidationLevel, cites,
};
use critx_wire::kernel::closure::{Checked, Edge, Limits, Occ, Ref, Refusal, admit, distinct_ids};
use critx_wire::kernel::custody::{self, narrow};
use critx_wire::kernel::disclosure::{self, Class, Entry};
use critx_wire::kernel::extension::{
    PTok, ReadSpec, Token, admit_policy, disjoint_regions, instance_of, intersects, may_intersect,
    within_permitted,
};
use critx_wire::kernel::incremental::{Change, classify, may_carry};
use critx_wire::kernel::keys::{admit_keys, conflicts, valid_key};
use critx_wire::kernel::lexical::parse_decimal;
use critx_wire::kernel::outcome::{
    CheckOutcome, Disposition, Obligation, covered, exit_code, is_error, receipt_well_formed,
    satisfied,
};
use critx_wire::kernel::relation::{self, Direction, Kind, Pair};
use critx_wire::kernel::vocabulary;
use sha2::{Digest, Sha256 as StreamHash};

type Parsed<T> = Result<T, String>;

fn bit(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

fn number<T: std::str::FromStr>(text: &str) -> Parsed<T> {
    text.parse().map_err(|_| "expected an in-range integer".into())
}

fn flag(text: &str) -> Parsed<bool> {
    match text {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err("expected flag 0 or 1".into()),
    }
}

fn list(text: &str, separator: char) -> Vec<&str> {
    if text.is_empty() { Vec::new() } else { text.split(separator).collect() }
}

fn fields<const N: usize>(text: &str, separator: char) -> Parsed<[&str; N]> {
    let parts: Vec<&str> = text.split(separator).collect();
    parts.try_into().map_err(|_| format!("expected {N} fields separated by '{separator}'"))
}

fn digest(value: u64) -> Sha256 {
    Sha256 { high: 0, low: u128::from(value) }
}

fn obligations(text: &str) -> Parsed<Vec<Obligation>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("expected paired obligation and outcome codes".into());
    }
    bytes
        .chunks(2)
        .map(|pair| {
            let required = match pair[0] {
                b'r' => true,
                b'o' => false,
                _ => return Err("expected r or o followed by P, F, U, N or S".into()),
            };
            let outcome = match pair[1] {
                b'P' => CheckOutcome::Pass,
                b'F' => CheckOutcome::Fail,
                b'U' => CheckOutcome::Unknown,
                b'N' => CheckOutcome::NotChecked,
                b'S' => CheckOutcome::Unsupported,
                _ => return Err("expected r or o followed by P, F, U, N or S".into()),
            };
            Ok(Obligation { required, outcome })
        })
        .collect()
}

fn pointer(text: &str) -> Parsed<Vec<Token>> {
    text.chars()
        .map(|c| c.to_digit(10).map(|d| d as Token).ok_or_else(|| "expected pointer digits".into()))
        .collect()
}

fn pattern(text: &str) -> Parsed<Vec<PTok>> {
    text.chars()
        .map(|c| match c {
            '*' => Ok(PTok::Any),
            _ => c
                .to_digit(10)
                .map(|d| PTok::Key(d as Token))
                .ok_or_else(|| "expected pattern digits or *".into()),
        })
        .collect()
}

fn regions(text: &str) -> Parsed<Vec<Vec<Token>>> {
    list(text, ';')
        .into_iter()
        .map(|part| {
            part.strip_prefix('/')
                .ok_or_else(|| "region needs a leading slash".into())
                .and_then(pointer)
        })
        .collect()
}

fn reference(text: &str) -> Parsed<Ref> {
    let [id, role, sha, interpreted] = fields(text, ',')?;
    Ok(Ref {
        id: number(id)?,
        role: number(role)?,
        digest: digest(number(sha)?),
        interpreted: flag(interpreted)?,
    })
}

fn occurrence(text: &str) -> Parsed<Occ> {
    let [id, role, sha, interpreted, verified] = fields(text, ',')?;
    Ok(Occ {
        id: number(id)?,
        role: number(role)?,
        digest: digest(number(sha)?),
        interpreted: flag(interpreted)?,
        verified: flag(verified)?,
    })
}

fn pick<T: Copy>(values: &[T], index: &str) -> Parsed<T> {
    let index: usize = number(index)?;
    values.get(index).copied().ok_or(format!("index {index} outside the vocabulary"))
}

fn optional(text: &str) -> Parsed<Option<u32>> {
    if text == "-" { Ok(None) } else { number(text).map(Some) }
}

fn binding(text: &str) -> Parsed<Binding> {
    let [id, role, bytes, sha, format, media_type, profile] = fields(text, ',')?;
    Ok(Binding {
        id: number(id)?,
        role: number(role)?,
        bytes: number(bytes)?,
        sha256: digest(number(sha)?),
        format: optional(format)?,
        media_type: optional(media_type)?,
        // The model's one profile is { id: 4, bytes: 2, sha256: N }.
        profile: optional(profile)?.map(|sha| ContractBinding {
            id: 4,
            bytes: 2,
            sha256: digest(u64::from(sha)),
        }),
    })
}

fn record(text: &str) -> Parsed<RecordBinding> {
    let [format, bytes, sha] = fields(text, ',')?;
    Ok(RecordBinding {
        format: number(format)?,
        bytes: number(bytes)?,
        sha256: digest(number(sha)?),
    })
}

fn level(text: &str) -> Parsed<ValidationLevel> {
    pick(&[ValidationLevel::Bytes, ValidationLevel::Header], text)
}

const FIXED: RecordBinding =
    RecordBinding { format: 9, bytes: 9, sha256: Sha256 { high: 0, low: 9 } };
const CATALOG: ContractBinding =
    ContractBinding { id: 9, bytes: 9, sha256: Sha256 { high: 0, low: 9 } };

fn custody_profile(text: &str) -> Parsed<custody::Profile> {
    let [manifest, artifact, total, sources] = fields(text, ',')?;
    Ok(custody::Profile {
        max_manifest: number(manifest)?,
        max_artifact: number(artifact)?,
        max_total: number(total)?,
        max_sources: number(sources)?,
    })
}

fn closure_text(table: &[Occ], result: &Result<Checked<8>, Refusal>) -> String {
    match result {
        Ok(checked) => {
            let members: Vec<_> = table
                .iter()
                .enumerate()
                .filter(|(index, _)| checked.member[*index])
                .map(|(index, occ)| format!("{index}={}", occ.id))
                .collect();
            format!("ok:{}:{}", checked.count, members.join(","))
        }
        Err(refusal) => format!(
            "err:{}",
            match refusal {
                Refusal::Missing => "missing",
                Refusal::Unverified => "unverified",
                Refusal::Depth => "depth",
                Refusal::NodeBudget => "nodes",
                Refusal::EdgeBudget => "edges",
                Refusal::Capacity => "capacity",
            }
        ),
    }
}

// Relation and disclosure tables.

fn ids(text: &str) -> Parsed<Vec<u32>> {
    list(text, ',').into_iter().map(number).collect()
}

fn rows<A: std::str::FromStr, B: std::str::FromStr>(
    text: &str,
    separator: char,
) -> Parsed<Vec<(A, B)>> {
    list(text, ';')
        .into_iter()
        .map(|row| {
            let [first, second] = fields(row, separator)?;
            Ok((number(first)?, number(second)?))
        })
        .collect()
}

fn mask_bit(mask: u32, index: u32) -> bool {
    index < 32 && (mask >> index) & 1 == 1
}

fn relation_edges(text: &str) -> Parsed<Vec<relation::Edge>> {
    list(text, ';')
        .into_iter()
        .map(|edge| {
            let [carrier, src, rel, dst] = fields(edge, ',')?;
            Ok(relation::Edge {
                carrier: number(carrier)?,
                src: number(src)?,
                rel: number(rel)?,
                dst: number(dst)?,
            })
        })
        .collect()
}

fn influence_pairs(text: &str) -> Parsed<Vec<Pair>> {
    Ok(rows::<u32, u32>(text, '>')?.into_iter().map(|(from, to)| Pair { from, to }).collect())
}

fn id_list(mut ids: Vec<u32>) -> String {
    ids.sort_unstable();
    ids.dedup();
    let listed: Vec<String> = ids.iter().map(u32::to_string).collect();
    listed.join(",")
}

fn outcome_of(text: &str) -> Parsed<CheckOutcome> {
    match text {
        "P" => Ok(CheckOutcome::Pass),
        "F" => Ok(CheckOutcome::Fail),
        "U" => Ok(CheckOutcome::Unknown),
        "N" => Ok(CheckOutcome::NotChecked),
        "S" => Ok(CheckOutcome::Unsupported),
        _ => Err("expected outcome P, F, U, N or S".into()),
    }
}

fn outcome_text(outcome: CheckOutcome) -> &'static str {
    match outcome {
        CheckOutcome::Pass => "P",
        CheckOutcome::Fail => "F",
        CheckOutcome::Unknown => "U",
        CheckOutcome::NotChecked => "N",
        CheckOutcome::Unsupported => "S",
    }
}

fn optional_digest(value: Option<Sha256>) -> String {
    match value {
        None => "-".into(),
        Some(sha) => sha.low.to_string(),
    }
}

fn closure_edges(text: &str) -> Parsed<Vec<Edge>> {
    list(text, ';')
        .into_iter()
        .map(|edge| {
            let (from, to) = edge.split_once('>').ok_or("edge without an arrow")?;
            Ok(Edge { from: number(from)?, to: reference(to)? })
        })
        .collect()
}

/// Evaluate a relation, disclosure or vocabulary case. `None` means another case kind.
fn evaluate_packet_case(kind: &str, input: &str) -> Option<Parsed<String>> {
    Some(match kind {
        "edg" => (|| -> Parsed<String> {
            let [kinds, edges, mask] = fields(input, '|')?;
            let kinds: Vec<Kind> = rows::<u32, u32>(kinds, ':')?
                .into_iter()
                .map(|(id, kind)| Kind { id, kind })
                .collect();
            let mask: u32 = number(mask)?;
            let sig = |rel: u32, source: u32, target: u32| {
                rel < 2 && source < 2 && target < 2 && mask_bit(mask, rel * 4 + source * 2 + target)
            };
            Ok(bit(relation::admit_edges(&kinds, &sig, &relation_edges(edges)?)).into())
        })(),
        "fnc" => (|| -> Parsed<String> {
            let [edges, mask] = fields(input, '|')?;
            let mask: u32 = number(mask)?;
            let functional = |rel: u32| mask_bit(mask, rel);
            Ok(bit(relation::functional_edges(&functional, &relation_edges(edges)?)).into())
        })(),
        "rnk" => (|| -> Parsed<String> {
            let [edges, mask, ranks] = fields(input, '|')?;
            let mask: u32 = number(mask)?;
            let ranks = ids(ranks)?;
            let strict = |rel: u32| mask_bit(mask, rel);
            let rank = |id: u32| ranks.get(id as usize).copied().unwrap_or(0);
            Ok(bit(relation::ranked_edges(&strict, &rank, &relation_edges(edges)?)).into())
        })(),
        "inf" => (|| -> Parsed<String> {
            let [edges, directions] = fields(input, '|')?;
            let [first, second] = fields(directions, ',')?;
            let (first, second): (u32, u32) = (number(first)?, number(second)?);
            let dir = |rel: u32| {
                let code = if rel == 0 { first } else { second };
                Direction { forward: code & 1 == 1, backward: code & 2 == 2 }
            };
            match relation::influence::<16, _>(&dir, &relation_edges(edges)?) {
                Ok(table) => {
                    let listed: Vec<String> = table
                        .as_slice()
                        .iter()
                        .map(|pair| format!("{}>{}", pair.from, pair.to))
                        .collect();
                    Ok(listed.join(";"))
                }
                Err(_) => Ok("capacity".into()),
            }
        })(),
        "clu" => (|| -> Parsed<String> {
            let [pairs, set] = fields(input, '|')?;
            Ok(bit(relation::closed_under(&influence_pairs(pairs)?, &ids(set)?)).into())
        })(),
        "ipt" => (|| -> Parsed<String> {
            let [pairs, changed, fuel] = fields(input, '|')?;
            Ok(
                match relation::impact::<8>(&influence_pairs(pairs)?, &ids(changed)?, number(fuel)?)
                {
                    Ok(set) => format!("ok:{}", id_list(set.as_slice().to_vec())),
                    Err(relation::Refusal::Budget) => "none".into(),
                    Err(relation::Refusal::Capacity) => "capacity".into(),
                },
            )
        })(),
        "pub" => (|| -> Parsed<String> {
            let [entry, base] = fields(input, '|')?;
            let [id, sha, class] = fields(entry, ',')?;
            let class = match class {
                "public" => Class::Public,
                "restricted" => Class::Restricted,
                "internal" => Class::Internal,
                _ => return Err("expected public, restricted or internal".into()),
            };
            let base: u64 = number(base)?;
            let entry = Entry { id: number(id)?, digest: digest(number(sha)?), class };
            if matches!(class, Class::Internal) && base.checked_add(u64::from(entry.id)).is_none() {
                return Err("commitment exceeds u64".into());
            }
            let commit = |id: u32| digest(base + u64::from(id));
            let public = disclosure::publish(&commit, &entry);
            Ok(format!(
                "{},{},{},{}",
                public.id,
                bit(public.present),
                optional_digest(public.digest),
                optional_digest(public.commitment)
            ))
        })(),
        "opn" => (|| -> Parsed<String> {
            let [mode, opening] = fields(input, '|')?;
            let [commitment, salt, sha] = fields(opening, ',')?;
            let mode: u32 = number(mode)?;
            let salt = number::<u64>(salt)?;
            let sha = number::<u64>(sha)?;
            let factor = if mode == 0 { 3 } else { 1 };
            salt.checked_mul(factor)
                .and_then(|n| n.checked_add(sha))
                .ok_or("opening exceeds u64")?;
            let h = |salt: u64, value: &Sha256| digest(salt * factor + value.low as u64);
            Ok(bit(disclosure::opens(&h, &digest(number(commitment)?), salt, &digest(sha))).into())
        })(),
        "pbo" => (|| -> Parsed<String> {
            let [reads, withheld, evaluated] = fields(input, '|')?;
            let patterns: Vec<Option<Vec<PTok>>> = list(reads, ';')
                .into_iter()
                .map(|read| match read.strip_prefix('P') {
                    Some(tokens) => pattern(tokens).map(Some),
                    None if read == "D" => Ok(None),
                    None => Err("expected D or a P-prefixed pattern".into()),
                })
                .collect::<Parsed<_>>()?;
            let specs: Vec<ReadSpec<'_>> = patterns
                .iter()
                .map(|entry| match entry {
                    Some(tokens) => ReadSpec::Pattern(tokens),
                    None => ReadSpec::Dynamic,
                })
                .collect();
            let owned = regions(withheld)?;
            let borrowed: Vec<&[Token]> = owned.iter().map(Vec::as_slice).collect();
            Ok(outcome_text(disclosure::public_outcome(&specs, &borrowed, outcome_of(evaluated)?))
                .into())
        })(),
        "pcl" => (|| -> Parsed<String> {
            let [table, edges, roots, limits, hidden] = fields(input, '|')?;
            let table: Vec<Occ> =
                list(table, ';').into_iter().map(occurrence).collect::<Parsed<_>>()?;
            let edges = closure_edges(edges)?;
            let roots: Vec<Ref> =
                list(roots, ';').into_iter().map(reference).collect::<Parsed<_>>()?;
            let [nodes, budget, depth] = fields(limits, ',')?;
            let limits = Limits {
                max_nodes: number(nodes)?,
                max_edges: number(budget)?,
                max_depth: number(depth)?,
            };
            let hidden = ids(hidden)?;
            let withheld = |id: u32| hidden.contains(&id);
            let shown =
                disclosure::public_admit::<8, 16, 16, _>(&withheld, &table, &edges, &roots, limits);
            let outcome = match disclosure::public_closure_outcome(&withheld, &table, &shown) {
                None => "-",
                Some(outcome) => outcome_text(outcome),
            };
            Ok(format!(
                "{outcome};{};{}",
                closure_text(&table, &shown),
                closure_text(&table, &admit::<8, 16>(&table, &edges, &roots, limits))
            ))
        })(),
        "ext" => (|| -> Parsed<String> {
            let [masks, relations, names, kinds, edges] = fields(input, '|')?;
            let [mask_x, mask] = fields(masks, ',')?;
            let (mask_x, mask): (u32, u32) = (number(mask_x)?, number(mask)?);
            let [base0, base1] = fields(relations, ',')?;
            let (base0, base1): (u32, u32) = (number(base0)?, number(base1)?);
            let [kbase0, kbase1] = fields(names, ',')?;
            let (kbase0, kbase1): (u32, u32) = (number(kbase0)?, number(kbase1)?);
            let signature = |mask: u32, rel: u32, source: u32, target: u32| {
                rel < 2 && source < 2 && target < 2 && mask_bit(mask, rel * 4 + source * 2 + target)
            };
            let sig_x = |rel: u32, source: u32, target: u32| signature(mask_x, rel, source, target);
            let sig = |rel: u32, source: u32, target: u32| signature(mask, rel, source, target);
            let base = |rel: u32| if rel == 0 { base0 } else { base1 };
            let kbase = |kind: u32| if kind == 0 { kbase0 } else { kbase1 };
            let kinds: Vec<Kind> = rows::<u32, u32>(kinds, ':')?
                .into_iter()
                .map(|(id, kind)| Kind { id, kind })
                .collect();
            let edges = relation_edges(edges)?;
            let full = vocabulary::narrower_check(&[0, 1], &[0, 1], &sig_x, &sig, &base, &kbase);
            let part = vocabulary::narrower_check(&[0], &[1], &sig_x, &sig, &base, &kbase);
            let image = vocabulary::to_base::<8, _>(&base, &edges)
                .ok_or("more edges than the capacity used here")?;
            let core = vocabulary::kinds_to_base::<8, _>(&kbase, &kinds)
                .ok_or("more declarations than the capacity used here")?;
            let dir = |rel: u32| Direction { forward: rel == 0, backward: rel != 0 };
            let through = |rel: u32| dir(base(rel));
            let of_image = relation::influence::<16, _>(&dir, image.as_slice())
                .map_err(|_| "more pairs than the capacity used here")?;
            let of_table = relation::influence::<16, _>(&through, &edges)
                .map_err(|_| "more pairs than the capacity used here")?;
            if of_image.as_slice() != of_table.as_slice() {
                return Err(
                    "the influence of the image differs from the influence under the base".into()
                );
            }
            let image_edges: Vec<String> = image
                .as_slice()
                .iter()
                .map(|edge| format!("{},{},{},{}", edge.carrier, edge.src, edge.rel, edge.dst))
                .collect();
            let core_kinds: Vec<String> =
                core.as_slice().iter().map(|kind| format!("{}:{}", kind.id, kind.kind)).collect();
            let pairs: Vec<String> = of_image
                .as_slice()
                .iter()
                .map(|pair| format!("{}>{}", pair.from, pair.to))
                .collect();
            Ok(format!(
                "{}{}{}{}|{}|{}|{}",
                bit(full),
                bit(part),
                bit(relation::admit_edges(&kinds, &sig_x, &edges)),
                bit(relation::admit_edges(core.as_slice(), &sig, image.as_slice())),
                image_edges.join(";"),
                core_kinds.join(";"),
                pairs.join(";")
            ))
        })(),
        _ => return None,
    })
}

fn evaluate(kind: &str, input: &str) -> Parsed<String> {
    if let Some(result) = evaluate_packet_case(kind, input) {
        return result;
    }
    match kind {
        "sat" => {
            let list = obligations(input)?;
            Ok(format!("{}{}", bit(satisfied(&list)), bit(covered(&list))))
        }
        "rcp" => {
            let [name, code, stated] = fields(input, ':')?;
            let disposition = match name {
                "C" => Disposition::Completed,
                "R" => Disposition::Refused,
                _ => return Err("expected disposition C or R".into()),
            };
            let list = obligations(code)?;
            // The receipt's stated result: none, or the satisfied and the
            // covered bit. The kernel's `receipt_well_formed` takes no result
            // (it is what the record writer calls for a completed receipt);
            // the result member is checked here with the kernel's readings of
            // the list: a completed receipt states its verdict, a refused one
            // none.
            let result = match stated {
                "-" => None,
                bits => {
                    let [satisfied_bit, covered_bit] = [bits.get(0..1), bits.get(1..2)];
                    match (satisfied_bit, covered_bit, bits.len()) {
                        (Some(s), Some(c), 2) => Some((flag(s)?, flag(c)?)),
                        _ => return Err("expected two result bits or -".into()),
                    }
                }
            };
            let states = match disposition {
                Disposition::Completed => result == Some((satisfied(&list), covered(&list))),
                Disposition::Refused => result.is_none(),
            };
            Ok(format!(
                "{}{}{}",
                bit(receipt_well_formed(disposition, &list) && states),
                exit_code(disposition, &list),
                bit(is_error(disposition))
            ))
        }
        "int" => {
            let [p, q] = fields(input, '|')?;
            Ok(bit(intersects(&pointer(p)?, &pointer(q)?)).into())
        }
        "may" => {
            let [p, e] = fields(input, '|')?;
            Ok(bit(may_intersect(&pattern(p)?, &pointer(e)?)).into())
        }
        "ins" => {
            let [p, r] = fields(input, '|')?;
            Ok(bit(instance_of(&pattern(p)?, &pointer(r)?)).into())
        }
        "pol" => {
            let [reads, unadmitted] = fields(input, '|')?;
            let patterns: Vec<Option<Vec<PTok>>> = list(reads, ';')
                .into_iter()
                .map(|read| match read.strip_prefix('P') {
                    Some(tokens) => pattern(tokens).map(Some),
                    None if read == "D" => Ok(None),
                    None => Err("expected D or a P-prefixed pattern".into()),
                })
                .collect::<Parsed<_>>()?;
            let specs: Vec<ReadSpec<'_>> = patterns
                .iter()
                .map(|entry| match entry {
                    Some(tokens) => ReadSpec::Pattern(tokens),
                    None => ReadSpec::Dynamic,
                })
                .collect();
            let owned = regions(unadmitted)?;
            let borrowed: Vec<&[Token]> = owned.iter().map(Vec::as_slice).collect();
            Ok(bit(admit_policy(&specs, &borrowed)).into())
        }
        "dis" => {
            let owned = regions(input)?;
            let borrowed: Vec<&[Token]> = owned.iter().map(Vec::as_slice).collect();
            Ok(bit(disjoint_regions(&borrowed)).into())
        }
        "wip" => {
            let [permitted, region] = fields(input, '|')?;
            let owned = regions(permitted)?;
            let borrowed: Vec<&[Token]> = owned.iter().map(Vec::as_slice).collect();
            Ok(bit(within_permitted(&borrowed, &pointer(region)?)).into())
        }
        "clo" => {
            let [table, edges, roots, limits] = fields(input, '|')?;
            let table: Vec<Occ> =
                list(table, ';').into_iter().map(occurrence).collect::<Parsed<_>>()?;
            let edges: Vec<Edge> = list(edges, ';')
                .into_iter()
                .map(|edge| {
                    let (from, to) = edge.split_once('>').ok_or("edge without an arrow")?;
                    Ok(Edge { from: number(from)?, to: reference(to)? })
                })
                .collect::<Parsed<_>>()?;
            let roots: Vec<Ref> =
                list(roots, ';').into_iter().map(reference).collect::<Parsed<_>>()?;
            let [nodes, budget, depth] = fields(limits, ',')?;
            let limits = Limits {
                max_nodes: number(nodes)?,
                max_edges: number(budget)?,
                max_depth: number(depth)?,
            };
            Ok(closure_text(&table, &admit::<8, 16>(&table, &edges, &roots, limits)))
        }
        "ids" => {
            let table: Vec<Occ> =
                list(input, ';').into_iter().map(occurrence).collect::<Parsed<_>>()?;
            Ok(bit(distinct_ids(&table)).into())
        }
        "chg" => {
            let [base, new, id] = fields(input, '|')?;
            let base: Vec<Occ> =
                list(base, ';').into_iter().map(occurrence).collect::<Parsed<_>>()?;
            let new: Vec<Occ> =
                list(new, ';').into_iter().map(occurrence).collect::<Parsed<_>>()?;
            Ok(match classify(&base, &new, number(id)?) {
                Change::Unchanged => "unchanged",
                Change::Added => "added",
                Change::Removed => "removed",
                Change::Modified => "modified",
            }
            .into())
        }
        "inc" => {
            let [base, new, edges, root] = fields(input, '|')?;
            let base: Vec<Occ> =
                list(base, ';').into_iter().map(occurrence).collect::<Parsed<_>>()?;
            let new: Vec<Occ> =
                list(new, ';').into_iter().map(occurrence).collect::<Parsed<_>>()?;
            let edges: Vec<Edge> = list(edges, ';')
                .into_iter()
                .map(|edge| {
                    let (from, to) = edge.split_once('>').ok_or("edge without an arrow")?;
                    Ok(Edge { from: number(from)?, to: reference(to)? })
                })
                .collect::<Parsed<_>>()?;
            let roots = [reference(root)?];
            let limits = Limits { max_nodes: 8, max_edges: 8, max_depth: 8 };
            let before = admit::<8, 16>(&base, &edges, &roots, limits);
            let carry = match &before {
                Ok(checked) => bit(may_carry(&base, &new, checked)),
                Err(_) => "-",
            };
            let after = admit::<8, 16>(&new, &edges, &roots, limits);
            Ok(format!("{};{carry};{}", closure_text(&base, &before), closure_text(&new, &after)))
        }
        "cit" => {
            let [citation, result] = fields(input, '|')?;
            let [ci, cp, cl] = fields(citation, ';')?;
            let [ri, rp, rl] = fields(result, ';')?;
            let cited: Vec<Binding> =
                list(ci, '+').into_iter().map(binding).collect::<Parsed<_>>()?;
            let produced: Vec<Binding> =
                list(ri, '+').into_iter().map(binding).collect::<Parsed<_>>()?;
            let citation = Citation {
                record: FIXED,
                inputs: &cited,
                parameters: record(cp)?,
                reader: ReaderSelection { catalog: CATALOG, reader: 1, level: level(cl)? },
            };
            let result = ResultIdentity {
                record: FIXED,
                inputs: &produced,
                parameters: record(rp)?,
                reader: ReaderSelection { catalog: CATALOG, reader: 1, level: level(rl)? },
            };
            Ok(bit(cites(&citation, &result)).into())
        }
        "key" => Ok(bit(valid_key(8, 3, input.as_bytes())).into()),
        "kcf" => {
            let [a, b] = fields(input, '|')?;
            Ok(bit(conflicts(a.as_bytes(), b.as_bytes())).into())
        }
        "kad" => {
            let keys: Vec<&[u8]> = list(input, ',').into_iter().map(str::as_bytes).collect();
            Ok(bit(admit_keys(8, 3, &keys)).into())
        }
        "dec" => {
            let [maximum, text] = fields(input, '|')?;
            Ok(match parse_decimal(number(maximum)?, text.as_bytes()) {
                None => "none".into(),
                Some(value) => value.to_string(),
            })
        }
        "cus" => {
            let [profile, manifest, artifacts] = fields(input, '|')?;
            let artifacts: Vec<u64> =
                list(artifacts, ',').into_iter().map(number).collect::<Parsed<_>>()?;
            Ok(bit(custody::admit(&custody_profile(profile)?, number(manifest)?, &artifacts))
                .into())
        }
        "nar" => {
            let [operator, requested] = fields(input, '|')?;
            let narrowed = narrow(&custody_profile(operator)?, &custody_profile(requested)?);
            Ok(format!(
                "{},{},{},{}",
                narrowed.max_manifest,
                narrowed.max_artifact,
                narrowed.max_total,
                narrowed.max_sources
            ))
        }
        _ => Err(UNKNOWN.into()),
    }
}

const UNKNOWN: &str = "unknown case kind";
const MAX_ROW: u64 = 65_536;
const USAGE: &str = "usage: critx-wire-revision-agreement TABLE.tsv";

struct Population<'a> {
    counts: &'a [(&'a str, u64)],
    sha256: &'a str,
}

// Sorted by kind, independent of the order in which the model emits its rows.
const EXPECTED: Population<'_> = Population {
    counts: &[
        ("chg", 1_323),
        ("cit", 51_984),
        ("clo", 1_371_552),
        ("clu", 910),
        ("cus", 1_020),
        ("dec", 1_570),
        ("dis", 156),
        ("edg", 123_969),
        ("ext", 88_064),
        ("fnc", 2_340),
        ("ids", 4_369),
        ("inc", 11_466),
        ("inf", 4_368),
        ("ins", 600),
        ("int", 225),
        ("ipt", 24_600),
        ("kad", 259),
        ("kcf", 116_281),
        ("key", 341),
        ("may", 600),
        ("nar", 9),
        ("opn", 108),
        ("pbo", 11_315),
        ("pcl", 113_004),
        ("pol", 2_263),
        ("pub", 24),
        ("rcp", 11_110),
        ("rnk", 37_044),
        ("sat", 1_111),
        ("wip", 465),
    ],
    sha256: "78c7122d73eaeb4419b57cefcaf415f884198dd2dd4cac19d3b2b1ff84b23e44",
};

fn compare(
    population: &Population<'_>,
    mut table: impl BufRead,
    mut out: impl Write,
    mut errors: impl Write,
) -> io::Result<ExitCode> {
    let mut totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let max_lines: u64 = population.counts.iter().map(|(_, n)| n).sum();
    let mut hash = StreamHash::new();
    let mut shown = 0;
    let mut lines = 0_u64;
    let mut row = Vec::new();
    loop {
        row.clear();
        let number = lines + 1;
        match table.by_ref().take(MAX_ROW + 1).read_until(b'\n', &mut row) {
            Ok(0) => break,
            Ok(n) if n as u64 > MAX_ROW => {
                writeln!(
                    errors,
                    "agreement: error: line {number} exceeds {MAX_ROW} bytes; check the table generator"
                )?;
                return Ok(ExitCode::FAILURE);
            }
            Err(error) => {
                writeln!(
                    errors,
                    "agreement: error: cannot read line {number}: {error}; check TABLE.tsv"
                )?;
                return Ok(ExitCode::from(2));
            }
            Ok(_) => {}
        }
        if number > max_lines {
            writeln!(errors, "agreement: error: more than {max_lines} rows; regenerate the table")?;
            return Ok(ExitCode::FAILURE);
        }
        lines = number;
        // Hash the original stream, including row order and line endings.
        hash.update(&row);
        let Ok(line) = std::str::from_utf8(&row) else {
            writeln!(
                errors,
                "agreement: error: line {lines} is not UTF-8; check the table encoding"
            )?;
            return Ok(ExitCode::from(2));
        };
        let line = line.strip_suffix("\r\n").or_else(|| line.strip_suffix('\n')).unwrap_or(line);
        let mut parts = line.splitn(3, '\t');
        let (Some(kind), Some(input), Some(expected)) = (parts.next(), parts.next(), parts.next())
        else {
            writeln!(
                errors,
                "agreement: error: line {lines}: supply tab-separated kind, input and expected result"
            )?;
            return Ok(ExitCode::FAILURE);
        };
        let actual = evaluate(kind, input);
        // Only recognized case names may become summary keys.
        let kind =
            if matches!(&actual, Err(reason) if reason == UNKNOWN) { "unknown" } else { kind };
        let entry = if let Some(entry) = totals.get_mut(kind) {
            entry
        } else {
            totals.entry(kind.to_owned()).or_default()
        };
        entry.0 += 1;
        if actual.as_deref() != Ok(expected) {
            entry.1 += 1;
            if shown < 20 {
                shown += 1;
                write!(errors, "agreement: error: line {lines} ({kind}): ")?;
                match actual {
                    Ok(value) => writeln!(
                        errors,
                        "kernel returned {value}; compare with the model result in column 3"
                    )?,
                    Err(reason) => writeln!(errors, "{reason}; check the generated case")?,
                }
            }
        }
    }
    if lines == 0 {
        writeln!(errors, "agreement: error: empty table; supply the model's generated cases")?;
    }
    let mut disagreements = 0;
    for (kind, (count, wrong)) in &totals {
        writeln!(out, "{kind}\tlines {count}\tdisagreements {wrong}")?;
        disagreements += wrong;
    }
    writeln!(out, "total\tlines {lines}\tdisagreements {disagreements}\tkinds {}", totals.len())?;
    out.flush()?;
    if lines == 0 || disagreements != 0 {
        return Ok(ExitCode::FAILURE);
    }
    let counts = totals.iter().map(|(kind, (count, _))| (kind.as_str(), *count));
    if !counts.eq(population.counts.iter().copied()) {
        writeln!(
            errors,
            "agreement: error: per-kind counts differ; regenerate the complete table"
        )?;
        return Ok(ExitCode::FAILURE);
    }
    let actual = format!("{:x}", hash.finalize());
    if actual != population.sha256 {
        writeln!(
            errors,
            "agreement: error: stream SHA-256 {actual} differs from {}; regenerate the complete table",
            population.sha256
        )?;
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

fn run(mut out: impl Write, mut errors: impl Write) -> io::Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    let path = match (args.next(), args.next()) {
        (Some(flag), None) if flag == "-h" || flag == "--help" => {
            writeln!(out, "{USAGE}")?;
            return Ok(ExitCode::SUCCESS);
        }
        (Some(flag), None) if flag == "-V" || flag == "--version" => {
            writeln!(out, "critx-wire-revision-agreement {}", env!("CARGO_PKG_VERSION"))?;
            return Ok(ExitCode::SUCCESS);
        }
        (Some(path), None) => path,
        _ => {
            writeln!(errors, "agreement: error: {USAGE}")?;
            return Ok(ExitCode::from(2));
        }
    };
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) => {
            let path = path.to_string_lossy();
            let (prefix, rest) = path.split_at(path.floor_char_boundary(256));
            writeln!(
                errors,
                "agreement: error: cannot open {}{}: {error}; check TABLE.tsv and read access",
                prefix.escape_debug(),
                if rest.is_empty() { "" } else { "…" }
            )?;
            return Ok(ExitCode::from(2));
        }
    };
    compare(&EXPECTED, BufReader::new(file), out, errors)
}

fn main() -> ExitCode {
    run(io::stdout().lock(), io::stderr().lock()).unwrap_or_else(|error| {
        let _ = writeln!(
            io::stderr().lock(),
            "agreement: error: cannot write output: {error}; check the destination"
        );
        ExitCode::from(2)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_rejections_and_successes_without_printing_case_data() -> io::Result<()> {
        let mut out = Vec::new();
        let mut errors = Vec::new();
        let cases = b"dec\t3|4\tnone\r\nsat\trP\t11\n";
        let hash = critx_wire::sha256_hex(cases);
        let sample = Population { counts: &[("dec", 1), ("sat", 1)], sha256: hash.as_str() };
        assert_eq!(compare(&sample, &cases[..], &mut out, &mut errors)?, ExitCode::SUCCESS);
        assert!(errors.is_empty());
        assert!(out.ends_with(b"total\tlines 2\tdisagreements 0\tkinds 2\n"));
        out.clear();
        let cases =
            b"\x1bprivate\tinput\tvalue\nsat\trP\tprivate\nopn\t0|0,18446744073709551615,1\t0\n"
                .repeat(10);
        assert_eq!(compare(&EXPECTED, &cases[..], &mut out, &mut errors)?, ExitCode::FAILURE);
        assert!(out.ends_with(b"total\tlines 30\tdisagreements 30\tkinds 3\n"));
        assert_eq!(errors.as_slice().lines().count(), 20);
        for bytes in [&errors, &out] {
            assert!(!bytes.contains(&0x1b));
            assert!(!String::from_utf8_lossy(bytes).contains("private"));
        }
        Ok(())
    }

    #[test]
    fn membership_distinguishes_shadowed_occurrences() {
        let table = [occurrence("0,0,0,1,1").unwrap(), occurrence("0,0,0,1,0").unwrap()];
        let root = reference("0,0,0,1").unwrap();
        let limits = Limits { max_nodes: 8, max_edges: 8, max_depth: 8 };
        let mut checked = admit::<8, 16>(&table, &[], &[root], limits).unwrap();
        let expected = "ok:1:0=0";
        assert_eq!(closure_text(&table, &Ok(checked)), expected);
        checked.member[1] = true;
        assert_ne!(closure_text(&table, &Ok(checked)), expected);
        checked.member[0] = false;
        assert_eq!(closure_text(&table, &Ok(checked)), "ok:1:1=0");
    }

    #[test]
    fn repeated_success_cannot_replace_a_refusal() -> io::Result<()> {
        let accepted = "clo\t0,0,0,1,1||0,0,0,1|8,8,8\tok:1:0=0\n";
        let refused = "clo\t0,0,0,1,0||0,0,0,1|8,8,8\terr:unverified\n";
        let original = format!("{accepted}{refused}");
        let hash = critx_wire::sha256_hex(original.as_bytes());
        let sample = Population { counts: &[("clo", 2)], sha256: hash.as_str() };
        assert_eq!(
            compare(&sample, original.as_bytes(), io::sink(), io::sink())?,
            ExitCode::SUCCESS
        );

        let mut out = Vec::new();
        let mut errors = Vec::new();
        let substituted = accepted.repeat(2);
        assert_eq!(
            compare(&sample, substituted.as_bytes(), &mut out, &mut errors)?,
            ExitCode::FAILURE
        );
        assert!(out.ends_with(b"total\tlines 2\tdisagreements 0\tkinds 1\n"));
        assert!(String::from_utf8_lossy(&errors).contains("stream SHA-256"));

        let wrong_counts = Population { counts: &[("clo", 1), ("ids", 1)], ..sample };
        assert_eq!(
            compare(&wrong_counts, original.as_bytes(), io::sink(), io::sink())?,
            ExitCode::FAILURE
        );
        Ok(())
    }

    #[test]
    fn refuses_oversized_rows_and_propagates_short_writes() -> io::Result<()> {
        let mut errors = Vec::new();
        let row = vec![b'x'; MAX_ROW as usize + 1];
        assert_eq!(compare(&EXPECTED, &row[..], io::sink(), &mut errors)?, ExitCode::FAILURE);
        assert!(String::from_utf8_lossy(&errors).contains("65536"));
        let error =
            compare(&EXPECTED, &b"sat\trP\t11\n"[..], &mut [0_u8; 3][..], io::sink()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        Ok(())
    }
}
