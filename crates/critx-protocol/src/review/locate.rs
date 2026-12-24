//! Locate a saved target for display; relocation does not transfer judgement.
use super::{Anchor, Span, Target};
use super::{Code, Error};
use critx_wire::sha256_hex;
use std::{cell::OnceCell, collections::BTreeMap, ops::Range};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    Exact(Range<usize>),
    Stale(&'static str),
    Ambiguous(&'static str),
    Imported(String),
    Missing(&'static str),
}

impl Span {
    #[must_use]
    pub fn range(&self, len: usize) -> Option<Range<usize>> {
        let range = usize::try_from(self.start).ok()?..usize::try_from(self.end).ok()?;
        (range.start <= range.end && range.end <= len).then_some(range)
    }
}

#[must_use]
pub fn locate(anchor: &Anchor, bytes: &[u8]) -> Location {
    let original = anchor.revision.byte_len == bytes.len() as u64
        && anchor.revision.sha256 == sha256_hex(bytes);
    let mut left = usize::MAX;
    SubjectIndex::new(bytes)
        .locate(&anchor.target, original, &mut left)
        .unwrap_or(Location::Missing("location budget"))
}
/// # Errors
/// Refuses a charge larger than the remaining location budget.
pub fn charge(left: &mut usize, n: usize) -> Result<(), Error> {
    *left = left
        .checked_sub(n)
        .ok_or_else(|| Error::new(Code::Limit, None, "/locate"))?;
    Ok(())
}
/// Reuse the text and heading indexes for multiple targets on one original.
#[derive(Debug)]
pub struct SubjectIndex<'a> {
    pub(super) bytes: &'a [u8],
    text: OnceCell<Option<&'a str>>,
    sections: OnceCell<BTreeMap<&'a str, Option<Range<usize>>>>,
}
impl<'a> SubjectIndex<'a> {
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            text: OnceCell::new(),
            sections: OnceCell::new(),
        }
    }
    /// # Errors
    /// Refuses work beyond the remaining budget. Set `original` only after binding the bytes.
    #[expect(
        clippy::indexing_slicing,
        reason = "J-INTERFACE: Span and section bounds precede slicing; each KMP match resets the prefix before reading another byte."
    )]
    pub fn locate(&self, t: &Target, original: bool, left: &mut usize) -> Result<Location, Error> {
        let absent = |s| {
            if original {
                Location::Missing(s)
            } else {
                Location::Stale(s)
            }
        };
        charge(left, 1)?;
        if let Target::Span { span } | Target::Element { span, .. } = t {
            if !original {
                return Ok(absent("subject changed"));
            }
            let Some(r) = span.range(self.bytes.len()) else {
                return Ok(absent("span outside original"));
            };
            if let Target::Element { sha256, .. } = t {
                charge(left, r.len())?;
                if *sha256 != sha256_hex(&self.bytes[r.clone()]) {
                    return Ok(Location::Stale("element changed"));
                }
            }
            return Ok(Location::Exact(r));
        }
        if self.text.get().is_none() {
            charge(left, self.bytes.len())?;
        }
        let Some(text) = *self
            .text
            .get_or_init(|| std::str::from_utf8(self.bytes).ok())
        else {
            return Ok(absent("not UTF-8 text"));
        };
        let heading = match t {
            Target::Section { heading } => Some(heading),
            Target::Quote { section, .. } => section.as_ref(),
            _ => None,
        };
        let scope = if let Some(h) = heading {
            if self.sections.get().is_none() {
                let _ = self.sections.set(index_sections(text, left)?);
            }
            charge(left, h.len())?;
            match self.sections.get().and_then(|m| m.get(h.as_str())) {
                None => return Ok(absent("section not found")),
                Some(None) => return Ok(Location::Ambiguous("duplicate heading")),
                Some(Some(r)) => r.clone(),
            }
        } else {
            0..text.len()
        };
        let Target::Quote {
            quote, occurrence, ..
        } = t
        else {
            return Ok(Location::Exact(scope));
        };
        if quote.is_empty() || *occurrence == Some(0) {
            return Ok(Location::Missing("invalid quote selector"));
        }
        if quote.len() > scope.len() {
            return Ok(absent("quote or occurrence not found"));
        }
        charge(left, scope.len())?;
        charge(left, quote.len().saturating_mul(size_of::<usize>()))?;
        // KMP failure links count overlapping matches without restarting a search.
        let pat = quote.as_bytes();
        let failure = failure_links(pat);
        let wanted = if original { *occurrence } else { None };
        let mut first = None;
        let mut count = 0u64;
        let mut j = 0;
        for (i, &b) in self.bytes[scope.clone()].iter().enumerate() {
            while j > 0 && pat[j] != b {
                j = failure[j - 1];
            }
            if pat[j] == b {
                j += 1;
            }
            if j == pat.len() {
                count += 1;
                let end = scope.start + i + 1;
                let r = end - pat.len()..end;
                if wanted == Some(count) {
                    return Ok(Location::Exact(r));
                }
                if wanted.is_none() && first.replace(r).is_some() {
                    return Ok(Location::Ambiguous("repeated quote"));
                }
                j = failure[j - 1];
            }
        }
        Ok(first.map_or_else(|| absent("quote or occurrence not found"), Location::Exact))
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "J-INTERFACE: Each KMP failure link is a strictly shorter prefix, so j stays below i."
)]
fn failure_links(pat: &[u8]) -> Vec<usize> {
    let mut failure = vec![0; pat.len()];
    let mut j = 0;
    for i in 1..pat.len() {
        while j > 0 && pat[j] != pat[i] {
            j = failure[j - 1];
        }
        if pat[j] == pat[i] {
            j += 1;
        }
        failure[i] = j;
    }
    failure
}

fn index_sections<'a>(
    text: &'a str,
    left: &mut usize,
) -> Result<BTreeMap<&'a str, Option<Range<usize>>>, Error> {
    charge(left, text.len())?;
    let mut out = BTreeMap::new();
    let mut open: Vec<(usize, &str, usize)> = Vec::new();
    let mut finish = |name, start, end| {
        out.entry(name)
            .and_modify(|r| *r = None)
            .or_insert(Some(start..end));
    };
    let mut offset = 0;
    let mut fence = None;
    for source in text.split_inclusive('\n') {
        let start = offset;
        offset += source.len();
        let line = source.trim_end().trim_start_matches(' ');
        if source.len() - source.trim_start_matches(' ').len() > 3 {
            continue;
        }
        if let Some(marker @ (b'~' | b'`')) = line.as_bytes().first().copied() {
            let width = line.bytes().take_while(|&b| b == marker).count();
            if width >= 3 {
                let rest = line.get(width..).unwrap_or("");
                match fence {
                    None if marker == b'~' || !rest.contains('`') => {
                        fence = Some((marker, width));
                    }
                    Some((m, w)) if m == marker && width >= w && rest.trim().is_empty() => {
                        fence = None;
                    }
                    _ => (),
                }
                continue;
            }
        }
        if fence.is_some() {
            continue;
        }
        let level = line.bytes().take_while(|b| *b == b'#').count();
        if !(1..=6).contains(&level) || !line[level..].starts_with([' ', '\t']) {
            continue;
        }
        let title = line[level..].trim();
        let stem = title.trim_end_matches('#');
        let title = if stem.ends_with([' ', '\t']) {
            stem.trim_end()
        } else {
            title
        };
        while let Some((_, name, from)) = open.pop_if(|v| v.0 >= level) {
            finish(name, from, start);
        }
        charge(left, 128)?;
        open.push((level, title, start));
    }
    for (_, name, start) in open {
        finish(name, start, text.len());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_backtick_code_span_does_not_open_fence_and_swallow_headings() -> Result<(), Error> {
        let doc = concat!(
            "```code``` at line start\n",
            "# Heading After Inline Code\n",
            "body text\n",
            "```rust\n",
            "# Ignored Inside Backtick Fence\n",
            "```\n",
            "~~~info ~tilde~\n",
            "# Ignored Inside Tilde Fence\n",
            "~~~\n",
            "# Heading After Fences\n",
            "tail\n",
        );
        let index = SubjectIndex::new(doc.as_bytes());
        let mut budget = usize::MAX;

        let after_inline = index.locate(
            &Target::Section {
                heading: "Heading After Inline Code".into(),
            },
            true,
            &mut budget,
        )?;
        assert!(matches!(after_inline, Location::Exact(_)));

        let ignored_bt = index.locate(
            &Target::Section {
                heading: "Ignored Inside Backtick Fence".into(),
            },
            true,
            &mut budget,
        )?;
        assert_eq!(ignored_bt, Location::Missing("section not found"));

        let ignored_tilde = index.locate(
            &Target::Section {
                heading: "Ignored Inside Tilde Fence".into(),
            },
            true,
            &mut budget,
        )?;
        assert_eq!(ignored_tilde, Location::Missing("section not found"));

        let after_fences = index.locate(
            &Target::Section {
                heading: "Heading After Fences".into(),
            },
            true,
            &mut budget,
        )?;
        assert!(matches!(after_fences, Location::Exact(_)));
        Ok(())
    }
}
