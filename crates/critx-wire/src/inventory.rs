//! Flat inventories of selected files. Implements: DD-04.
use crate::{
    ArtifactSet, Bytes, Code, Digest, Key, Limits, RecordRef, Refusal, W, WireError,
    artifacts::KeyIndex, parse_bounded_json_with_budget,
};
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Read, Write};

#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub const INVENTORY_FORMAT: &str = "critx.inventory/1";

/// File outcomes are independent; a member's content never selects another file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub enum BodyStatus {
    Match,
    MissingBody,
    BindingMismatch,
}

fn check_entries<'a>(
    entries: impl Iterator<Item = &'a Bytes>,
    limits: &Limits,
    own: Option<&'a Key>,
) -> W<()> {
    let mut index = KeyIndex::default();
    if let Some(key) = own {
        index.insert(key.as_str(), &limits.artifacts)?;
    }
    let mut total = 0;
    for (i, entry) in entries.enumerate() {
        let at = |e: WireError, field| {
            let mut r = Refusal::from(e).at_node(format!("/entries/{i}/{field}"));
            r.key = Some(entry.key.clone());
            r
        };
        limits
            .artifacts
            .charge(&mut total, entry.byte_len)
            .map_err(|e| at(e, "byte_len"))?;
        index
            .insert(entry.key.as_str(), &limits.artifacts)
            .map_err(|e| at(e, "key"))?;
    }
    Ok(())
}

/// Decode a standalone inventory shape; this does not verify a cited inventory.
///
/// # Errors
/// The inventory is malformed, out of order, conflicting or over a limit.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_inventory(bytes: &[u8], limits: &Limits) -> W<Vec<Bytes>> {
    let mut nodes = limits.json.max_nodes;
    read_inventory_at(bytes, limits, None, &mut nodes)
}
/// Bind the original inventory in the citing view before checking a single entry.
///
/// # Errors
/// The inventory binding fails or the bound inventory is invalid.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_bound_inventory(
    reference: &RecordRef,
    set: &ArtifactSet<'_>,
    limits: &Limits,
) -> W<Vec<Bytes>> {
    let mut nodes = limits.json.max_nodes;
    read_bound_inventory_with_budget(reference, set, limits, &mut nodes)
}
/// Bound inventory reader for a caller validating several records under one node budget.
///
/// # Errors
/// The inventory binding fails or the bound inventory exceeds the remaining budget or is invalid.
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn read_bound_inventory_with_budget(
    reference: &RecordRef,
    set: &ArtifactSet<'_>,
    limits: &Limits,
    nodes: &mut usize,
) -> W<Vec<Bytes>> {
    let bytes = set.bind_expected(reference, INVENTORY_FORMAT)?;
    read_inventory_at(bytes, limits, Some(&reference.key), nodes)
        .map_err(|e| inventory_error(e, &reference.key))
}

fn inventory_error(error: WireError, inventory: &Key) -> WireError {
    let mut r = Refusal::from(error);
    if r.key.get_or_insert_with(|| inventory.clone()) != inventory {
        r.inventory_key = Some(Box::new(inventory.clone()));
    }
    r.into()
}
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: inventory refusals expose the canonical code and exact row pointer, not lower-level errors"
)]
fn read_inventory_at(
    bytes: &[u8],
    limits: &Limits,
    own: Option<&Key>,
    nodes: &mut usize,
) -> W<Vec<Bytes>> {
    let mut json = limits.json;
    // No inventory object has more than three members. Stop an oversized array in the parser.
    json.max_container_entries = json
        .max_container_entries
        .min(limits.artifacts.max_files.max(3));
    let mut value = parse_bounded_json_with_budget(bytes, json, nodes).map_err(|mut e| {
        // The early array guard came from the file budget, not the JSON budget.
        if let WireError::JsonLimitExceeded {
            limit: name @ "json/max_container_entries",
            ..
        } = &mut e
            && json.max_container_entries < limits.json.max_container_entries
        {
            *name = "artifacts/max_files";
        }
        e
    })?;
    let bad = |at| Refusal::new(Code::MalformedInput, None, at);
    let object = value.as_object_mut().ok_or_else(|| bad(""))?;
    let format = object.remove("format").ok_or_else(|| bad("/format"))?;
    let id = format.as_str().ok_or_else(|| bad("/format"))?;
    if id != INVENTORY_FORMAT {
        return Err(Refusal::new(Code::UnsupportedFormat, None, "/format").into());
    }
    let Some(Value::Array(items)) = object.remove("entries") else {
        return Err(bad("/entries").into());
    };
    if !object.is_empty() {
        return Err(bad("").into());
    }
    limits
        .artifacts
        .count(items.len())
        .map_err(|_| Refusal::limit("artifacts/max_files", own.cloned(), "/entries"))?;
    let mut entries: Vec<Bytes> = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        let at = |key: Option<&Key>, field: &str| {
            Refusal::new(
                Code::MalformedInput,
                key.cloned(),
                format!("/entries/{i}{field}"),
            )
        };
        let Value::Object(mut fields) = item else {
            return Err(at(None, "").into());
        };
        let key: Key = serde_json::from_value(fields.remove("key").unwrap_or(Value::Null))
            .map_err(|_| at(None, "/key"))?;
        let byte_len = fields
            .remove("byte_len")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| at(Some(&key), "/byte_len"))?;
        let sha256 = serde_json::from_value(fields.remove("sha256").unwrap_or(Value::Null))
            .map_err(|_| at(Some(&key), "/sha256"))?;
        if !fields.is_empty() {
            return Err(at(Some(&key), "").into());
        }
        let entry = Bytes {
            byte_len,
            key,
            sha256,
        };
        if entries.last().is_some_and(|prev| prev.key >= entry.key) {
            return Err(Refusal::new(
                Code::InvalidRelationship,
                Some(entry.key),
                format!("/entries/{i}/key"),
            )
            .into());
        }
        entries.push(entry);
    }
    check_entries(entries.iter(), limits, own)?;
    Ok(entries)
}

/// Bound the encoded buffer *before* extending it, including JSON escape expansion.
struct Output {
    bytes: Vec<u8>,
    max: usize,
}
impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.max.saturating_sub(self.bytes.len()) {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Write canonical UTF-8, sorted by the original spelling, without mutating the caller's list.
///
/// # Errors
/// The entries conflict or exceed an inventory limit.
#[expect(
    clippy::map_err_ignore,
    reason = "J-INTERFACE: inventory refusals expose the canonical code and exact row pointer, not lower-level errors"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn inventory_bytes(entries: &[Bytes], limits: &Limits) -> W<Vec<u8>> {
    // These fields and those of Bytes are declared in canonical key order.
    #[derive(Serialize)]
    struct Inventory<'a> {
        entries: Vec<&'a Bytes>,
        format: &'static str,
    }
    limits
        .artifacts
        .count(entries.len())
        .map_err(|_| Refusal::limit("artifacts/max_files", None, "/entries"))?;
    let json = limits.json;
    json.check_input(0)?;
    // Root, its two keys and two values; seven nodes per three-member binding.
    let nodes = entries.len().checked_mul(7).and_then(|n| n.checked_add(5));
    if nodes.is_none_or(|n| n > json.max_nodes) {
        return Err(Refusal::limit("json/max_nodes", None, "/entries").into());
    }
    if json.max_depth < if entries.is_empty() { 1 } else { 3 } {
        return Err(Refusal::limit("json/max_depth", None, "/entries").into());
    }
    if entries.len().max(if entries.is_empty() { 2 } else { 3 }) > json.max_container_entries {
        return Err(Refusal::limit("json/max_container_entries", None, "/entries").into());
    }
    if INVENTORY_FORMAT.len() > json.max_string_bytes {
        return Err(Refusal::limit("json/max_string_bytes", None, "/format").into());
    }
    for (i, e) in entries.iter().enumerate() {
        let field = if e.key.as_str().len() > json.max_string_bytes {
            "key"
        } else if 64 > json.max_string_bytes {
            "sha256"
        } else {
            continue;
        };
        return Err(Refusal::limit(
            "json/max_string_bytes",
            Some(e.key.clone()),
            format!("/entries/{i}/{field}"),
        )
        .into());
    }
    check_entries(entries.iter(), limits, None)?;
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.key.cmp(&b.key));
    let mut output = Output {
        bytes: Vec::new(),
        max: json.max_bytes,
    };
    serde_json::to_writer(
        &mut output,
        &Inventory {
            entries: sorted,
            format: INVENTORY_FORMAT,
        },
    )
    .map_err(|source| {
        if source.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            WireError::Limit {
                parameter: "json/max_bytes",
            }
        } else {
            WireError::JsonSerialize { source }
        }
    })?;
    Ok(output.bytes)
}

/// Compare one stream without buffering its body. One extra octet suffices to reject an overrun.
fn compare<R: Read>(entry: &Bytes, mut body: R) -> io::Result<BodyStatus> {
    let mut prefix = (&mut body).take(entry.byte_len);
    let hash = Digest::from_reader(&mut prefix)?;
    let matches = prefix.limit() == 0
        && hash.as_str().strip_prefix("sha256:") == Some(entry.sha256.as_str())
        && io::copy(&mut body.take(1), &mut io::sink())? == 0;
    Ok(if matches {
        BodyStatus::Match
    } else {
        BodyStatus::BindingMismatch
    })
}

/// Return one row per inventory entry. Unselected bodies are not read. Callers requiring an
/// exact package additionally reject extras. An unreadable stream supplies no complete body;
/// duplicate streams for one key are ambiguous and cannot match.
///
/// # Errors
/// The manifest is unbound, invalid or over a limit, or a supplied body cannot be read within the limits.
#[expect(
    clippy::indexing_slicing,
    reason = "J-FALSE-POSITIVE: the search returns an index into the same rows"
)]
#[cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        unused_attributes,
        reason = "J-FALSE-POSITIVE: rustc honors this libtest-only API expectation but diagnoses its scope"
    )
)]
pub fn verify_inventory<R: Read>(
    reference: &RecordRef,
    set: &ArtifactSet<'_>,
    bodies: impl Iterator<Item = (Key, R)>,
    limits: &Limits,
) -> W<Vec<(Bytes, BodyStatus)>> {
    let mut rows: Vec<_> = read_bound_inventory(reference, set, limits)?
        .into_iter()
        .map(|e| (e, None))
        .collect();
    let mut matched = 0;
    for (key, body) in bodies {
        if let Ok(index) = rows.binary_search_by(|(entry, _)| entry.key.cmp(&key)) {
            if matched >= limits.artifacts.max_files {
                return Err(inventory_error(
                    Refusal::limit(
                        "artifacts/max_files",
                        Some(key),
                        format!("/entries/{index}"),
                    )
                    .into(),
                    &reference.key,
                ));
            }
            matched += 1;
            let (entry, status) = &mut rows[index];
            *status = Some(if status.is_some() {
                BodyStatus::BindingMismatch
            } else {
                compare(entry, body).unwrap_or(BodyStatus::MissingBody)
            });
        }
    }
    Ok(rows
        .into_iter()
        .map(|(e, status)| (e, status.unwrap_or(BodyStatus::MissingBody)))
        .collect())
}
