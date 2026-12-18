//! Extract required review items from selected original bytes, never from a saved review.
use super::{
    Anchor, ArtifactSet, Bytes, Code, Error, Key, Limits, Span, Subject, Target, Unit,
    canonical_json_bytes, decode_shape, model, parse_bounded_json, require_format, validate,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::fmt;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
pub const REQUIREMENTS_FORMAT: &str = "critx.review-requirements/1";
model::object!(Requirement {
    unit: Unit,
    judge: bool
});
impl From<Unit> for Requirement {
    fn from(unit: Unit) -> Self {
        Self {
            judge: unit.consequential,
            unit,
        }
    }
}
// The format belongs to the exchanged record; callers cannot override it.
model::object!(RequirementsRecord { format: String, units: Vec<Requirement> });
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Requirements {
    pub units: Vec<Requirement>,
}
impl Requirements {
    /// # Errors
    /// Returns a refusal if the requirements cannot be encoded.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Record<'a> {
            format: &'static str,
            units: &'a [Requirement],
        }
        Ok(canonical_json_bytes(&Record {
            format: REQUIREMENTS_FORMAT,
            units: &self.units,
        })?)
    }
    /// # Errors
    /// Refuses malformed or unsupported records and more than 65,536 units.
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self, Error> {
        let value = parse_bounded_json(bytes, limits.json)?;
        require_format(&value, REQUIREMENTS_FORMAT)?;
        let record: RequirementsRecord = decode_shape(value)?;
        if record.units.len() > MAX_UNITS {
            return Err(limit(None));
        }
        Ok(Self {
            units: record.units,
        })
    }
}

const MAX_UNITS: usize = 65_536;
const DIFF_BYTES: usize = 64 << 20;
const DIFF_CHANGED_LINES: usize = 65_536;
const DIFF_WORK: usize = 32 * 1024 * 1024;
fn limit(path: Option<&Key>) -> Error {
    Error::new(Code::Limit, path.cloned(), "/requirements/units")
}

// Myers frontier: at depth d, slot j (j deletions) is diagonal k = 2*j - d.
// Keep the greater post-edit x; if equal, take the insertion.
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: The frontier has exactly j slots at the right boundary and more elsewhere."
)]
fn deletion(prev: &[u32], j: usize) -> bool {
    j == prev.len() || (j > 0 && prev[j - 1] >= prev[j])
}

#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::similar_names,
    reason = "J-INTERFACE: Myers coordinates use x, y, d, j on sides a and b. The 64 MiB cap bounds offsets and each frontier stores one slot per reachable diagonal."
)]
fn line_hunks(
    a: &str,
    b: &str,
    distance: &mut usize,
    work: &mut usize,
) -> Option<[Vec<Range<usize>>; 2]> {
    let prefix: usize = a
        .split_inclusive('\n')
        .zip(b.split_inclusive('\n'))
        .take_while(|(x, y)| x == y)
        .map(|(x, _)| x.len())
        .sum();
    let [a, b] = [a, b].map(|s| &s[prefix..]);
    let suffix: usize = a
        .split_inclusive('\n')
        .rev()
        .zip(b.split_inclusive('\n').rev())
        .take_while(|(x, y)| x == y)
        .map(|(x, _)| x.len())
        .sum();
    let [a, b] = [a, b].map(|s| &s[..s.len() - suffix]);
    let [n, m] = [a, b].map(|s| s.split_inclusive('\n').count());
    let size = n + m;
    let mut hunks: [Vec<Range<usize>>; 2] = Default::default();
    if size == 0 {
        return Some(hunks);
    }
    let max_d = size.min(*distance).min(*work / size);
    if n.abs_diff(m).max(1) > max_d {
        return None;
    }
    if n == 0 || m == 0 {
        let side = usize::from(n == 0);
        hunks[side].push(prefix..prefix + [a, b][side].len());
        *distance -= size;
        *work -= size * size;
        return Some(hunks);
    }

    // The byte limit fits offsets and frontier positions in u32.
    let offsets = [(a, n), (b, m)].map(|(s, count)| {
        let mut offsets = Vec::with_capacity(count + 1);
        offsets.push(0u32);
        let mut end = 0;
        for line in s.split_inclusive('\n') {
            end += line.len() as u32;
            offsets.push(end);
        }
        offsets
    });
    let span = |side: usize, i: usize| offsets[side][i] as usize..offsets[side][i + 1] as usize;
    let mut trace = vec![vec![0u32]]; // Depth zero: the common prefix is already gone.
    let (d, mut j) = 'search: {
        for d in 1..=max_d {
            let prev = &trace[d - 1];
            let mut next = Vec::with_capacity(d + 1);
            for j in 0..=d {
                let mut x = if deletion(prev, j) {
                    prev[j - 1] + 1
                } else {
                    prev[j]
                } as usize;
                let mut y = (x - j) + (d - j);
                while x < n && y < m && a[span(0, x)] == b[span(1, y)] {
                    x += 1;
                    y += 1;
                }
                if (x, y) == (n, m) {
                    break 'search (d, j);
                }
                next.push(x as u32);
            }
            trace.push(next);
        }
        return None;
    };

    // Retrace just the edits, coalescing adjacent lines in original bytes.
    for (depth, row) in trace.iter().enumerate().rev() {
        let del = deletion(row, j);
        j -= usize::from(del);
        let x = row[j] as usize;
        let (side, i) = if del {
            (0, x)
        } else {
            (1, (x - j) + (depth - j))
        };
        let r = span(side, i);
        let start = prefix + r.start;
        let end = prefix + r.end;
        if let Some(last) = hunks[side].last_mut()
            && end == last.start
        {
            last.start = start;
        } else {
            hunks[side].push(start..end);
        }
    }
    for side in &mut hunks {
        side.reverse();
    }
    *distance -= d;
    *work -= size * d;
    Some(hunks)
}
fn paths(s: &[Subject]) -> Result<BTreeMap<&Key, &Bytes>, Error> {
    let mut m = BTreeMap::new();
    for (i, v) in s.iter().enumerate() {
        validate::require(
            m.insert(&v.path, &v.original).is_none(),
            format!("/subjects/{i}/path"),
        )?;
    }
    Ok(m)
}
#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: Both sides share one diff budget. Only original line boundaries or the entire bound body supply the emitted span."
)]
fn emit(
    result: &mut Requirements,
    selected: &BTreeSet<Option<&String>>,
    path: &Key,
    rev: &Bytes,
    body: &[u8],
    side: &str,
    span: Range<usize>,
) -> Result<(), Error> {
    let digest = critx_wire::sha256_hex(&body[span.clone()]);
    let target = Target::Span {
        span: Span {
            start: span.start as u64,
            end: span.end as u64,
        },
    };
    for &criterion in selected {
        if result.units.len() >= MAX_UNITS {
            return Err(limit(Some(path)));
        }
        let key = canonical_json_bytes(&(path, side, span.start, span.end, criterion))?;
        result.units.push(
            Unit {
                id: format!("u4-{}", critx_wire::sha256_hex(&key)),
                subject: path.clone(),
                anchor: Anchor {
                    document: path.clone(),
                    revision: rev.clone(),
                    target: target.clone(),
                },
                criterion: criterion.cloned(),
                item_sha256: digest.clone(),
                consequential: true,
            }
            .into(),
        );
    }
    Ok(())
}
/// `current` and `baseline` are independent views, with one selected version per path.
/// Added/deleted or non-line-diffable sources use a whole-original unit. Every changed
/// hunk on each side otherwise has its own unit for each selected criterion.
/// # Errors
/// Refuses duplicate paths or criteria, binding mismatches, and exhausted unit or diff budgets.
pub fn derive_requirements(
    current: (&[Subject], &ArtifactSet<'_>),
    baseline: Option<(&[Subject], &ArtifactSet<'_>)>,
    criteria: &[String],
) -> Result<Requirements, Error> {
    let now = paths(current.0)?;
    let old = paths(baseline.map_or(&[], |v| v.0))?;
    let mut result = Requirements::default();
    let mut selected = BTreeSet::new();
    for (i, c) in criteria.iter().enumerate() {
        validate::require(
            !c.trim().is_empty() && selected.insert(Some(c)),
            format!("/criteria/{i}"),
        )?;
    }
    if selected.is_empty() {
        selected.insert(None);
    }
    let mut bytes = DIFF_BYTES;
    let mut changed_lines = DIFF_CHANGED_LINES;
    let mut work = DIFF_WORK;
    for path in old
        .keys()
        .chain(now.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        let before = old
            .get(path)
            .zip(baseline)
            .map(|(&b, (_, s))| s.bind_bytes(b).map(|v| (b, v)))
            .transpose()?;
        let after = now
            .get(path)
            .map(|&b| current.1.bind_bytes(b).map(|v| (b, v)))
            .transpose()?;
        if let (Some((_, a)), Some((_, b))) = (before, after)
            && a == b
        {
            continue;
        }
        if let (Some((old, a)), Some((new, b))) = (before, after) {
            bytes = bytes
                .checked_sub(a.len().saturating_add(b.len()))
                .ok_or_else(|| limit(Some(path)))?;
            if let (Ok(x), Ok(y)) = (std::str::from_utf8(a), std::str::from_utf8(b)) {
                let [removed, added] = line_hunks(x, y, &mut changed_lines, &mut work)
                    .ok_or_else(|| limit(Some(path)))?;
                for span in removed {
                    emit(&mut result, &selected, path, old, a, "before", span)?;
                }
                for span in added {
                    emit(&mut result, &selected, path, new, b, "after", span)?;
                }
                continue;
            }
        }
        for (side, entry) in [("before", before), ("after", after)] {
            if let Some((rev, body)) = entry {
                emit(&mut result, &selected, path, rev, body, side, 0..body.len())?;
            }
        }
    }
    Ok(result)
}
