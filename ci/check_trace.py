"""Check the foundation record against the tagged Rust files in this checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
RECORD = Path("docs/requirements.md")
GROUP_ID = r"FND-(?:0[1-9]|[1-9][0-9])"
# Existing criterion IDs are published without padding. New groups start at 01.
TAG_IDS = {"Implements": GROUP_ID, "Verifies": rf"{GROUP_ID}-(?:0[1-9]|[1-9][0-9]*)"}
STRENGTH_CELLS = {
    cell: strength
    for strength in ("V1", "V2", "V3", "V4", "V5")
    for cell in (strength, f"`{strength}`", f"![](ranks/{strength.lower()}.svg) `{strength}`")
}
# Keep proof-bound Wire sources unchanged for the frozen and replay manifests.
FROZEN_WIRE_SOURCES = {Path("crates/critx-wire/src/artifacts.rs"), Path("crates/critx-wire/src/inventory.rs")}
# Unlike the two DD-04 sources, these modules have no in-file tag.
FROZEN_WIRE_MODULES = {
    Path("crates/critx-wire/src/bounded.rs"): "FND-02",
    Path("crates/critx-wire/src/digest.rs"): "FND-02",
    Path("crates/critx-wire/src/format.rs"): "FND-02",
    Path("crates/critx-wire/src/json.rs"): "FND-02",
    Path("crates/critx-wire/src/native.rs"): "FND-02",
    Path("crates/critx-wire/src/kernel/mod.rs"): "FND-03",
    Path("crates/critx-wire/src/packet/mod.rs"): "FND-03",
    Path("crates/critx-wire/src/kernel/partition.rs"): "FND-04",
    Path("crates/critx-wire/src/kernel/morphism.rs"): "FND-05",
}
PROTOCOL_PROOFS = {Path(f"crates/critx-protocol/src/{module}.rs") for module in ("formal", "verification")}


def write_result(text: str, *, end="\n", file=None) -> None:
    stream = sys.stdout if file is None else file
    try:
        print(text, end=end, file=stream, flush=True)
    except OSError as exc:
        site = "output stream"
        if stream is sys.stdout:
            site = "stdout"
            sys.stdout = None  # Do not retry a failed buffered write at shutdown.
        sys.exit(f"trace: error: cannot write {site}: {exc.strerror}; check the output destination")


class TraceParser(argparse.ArgumentParser):
    def print_help(self, file=None) -> None:
        write_result(self.format_help(), end="", file=file)

    def error(self, message: str) -> None:
        # Argparse can include arbitrary argument values in its message.
        super().error("use --regen and --cert together for import, optionally with --receipts; see --help")


def location(path: Path, line: int) -> str:
    name = path.as_posix()
    return f"{ascii(name[:256])[1:-1]}{'…' if len(name) > 256 else ''}:{line}"


def criterion_id(group, ordinal):
    digits = str(ordinal).zfill(2) if group >= "FND-08" else str(ordinal)
    return f"{group}-{digits}"


def alias_id(tag: str) -> str:
    group, ordinal = tag.rsplit("-", 1)
    return f"{group.replace('FND-', 'REQ-FND', 1)}-{int(ordinal)}"


def definitions(text):
    groups, criteria = {}, {}
    group = None
    ordinal = 0
    for number, line in enumerate(text.splitlines(), 1):
        line = line.lstrip(" \t")
        # A group has one contiguous table. A new group may follow its last row directly.
        if ordinal and not line.startswith("|"):
            group, ordinal = None, 0
        if line.startswith(("# ", "## ", "####")):
            if group and not ordinal:
                raise ValueError(f"{RECORD}:{number}: no requirements for {group}")
            group, ordinal = None, 0
        elif line.startswith("### "):
            match = re.fullmatch(rf"### (?:`({GROUP_ID})`|({GROUP_ID})) — .+", line)
            ident = (match[1] or match[2]) if match else None
            if ident in groups:
                raise ValueError(f"{RECORD}:{number}: duplicate group {ident}")
            expected = f"FND-{len(groups) + 1:02d}"
            if ident != expected:
                raise ValueError(f"{RECORD}:{number}: expected group {expected}")
            if group and not ordinal:
                raise ValueError(f"{RECORD}:{number}: no requirements for {group}")
            group, ordinal = expected, 0
            groups[group] = set()
        elif line.startswith("|") and not line.startswith(("| ID |", "| ---")):
            cells = line.strip("|").split("|")
            if len(cells) != 4:
                raise ValueError(f"{RECORD}:{number}: expected four requirement columns")
            ident, _, acceptance, raw_strength = (v.strip() for v in cells)
            if ident in criteria:
                raise ValueError(f"{RECORD}:{number}: duplicate requirement {ident[:64]}")
            if not group:
                raise ValueError(f"{RECORD}:{number}: missing group for requirement")
            ordinal += 1
            expected = criterion_id(group, ordinal)
            if ident != expected:
                raise ValueError(f"{RECORD}:{number}: expected requirement {expected}")
            strength = STRENGTH_CELLS.get(raw_strength)
            if strength is None:
                raise ValueError(f"{RECORD}:{number}: expected strength V1 through V5, "
                                 "with backticks required after a matching badge")
            criteria[ident] = group, acceptance, strength
        elif group and line.startswith("Tagged modules: "):
            groups[group].update(re.findall(r"`([\w-]+(?:::\w+)+)`", line))
    if not groups:
        raise ValueError("no requirements")
    if group and not ordinal:
        raise ValueError(f"{RECORD}: no requirements for {group}")
    return groups, criteria


TAG = re.compile(r"\b(Implements|Verifies):")
# Keep delimiters inside literals and nested comments out of the item depth.
TOKEN = re.compile(r'''//[^\n]*|/\*|(?:br|cr|r)(?P<hash>\#*)"[\s\S]*?"(?P=hash)'''
                   r'''|"(?:\\[\s\S]|[^"\\])*"|'(?:\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|.)|[^'\\\n])'|\w+|[^\s]''')
BLOCK = re.compile(r"/\*|\*/")
DOC = re.compile(r'#\s*(!?)\s*\[\s*doc\s*=\s*(?:r(?P<h>#*)"(?P<raw>(?:(?!"(?P=h))[\s\S])*)"(?P=h)'
                 r'|"(?P<cooked>(?:\\[\s\S]|[^"\\])*)")\s*\]')
END_OF_LINE = re.compile(r"[^\S\n]*(?:\n|\Z)")


def tagged_comments(text, path):
    """Locate literal tags, including in docs whose target we cannot identify."""
    if not TAG.search(text):
        return
    pos, line, depth = 0, 1, 0
    in_proofs = False
    previous = ""
    attr_depth = doc_depth = None
    while token := TOKEN.search(text, pos):
        start, end = token.span()
        line += text.count("\n", pos, start)
        value = token[0]
        comment = value.startswith(("//", "/*"))
        placement = None
        body = value
        body_start = start
        if value == "#" and (attr := DOC.match(text, start)):
            group = "raw" if attr["raw"] is not None else "cooked"
            body, body_start = attr[group], attr.start(group)
            end = attr.end()
            value = attr[0]
            placement = "inner" if attr[1] else "outer"
        elif value.startswith("//!") or value.startswith("///") and not value.startswith("////"):
            placement = "inner" if value.startswith("//!") else "outer"
        elif value == "/*":
            nested = 1
            for delimiter in BLOCK.finditer(text, end):
                nested += 1 if delimiter[0] == "/*" else -1
                if not nested:
                    end = delimiter.end()
                    break
            else:
                end = len(text)
            value = text[start:end]
            body = value[2:-2]
            if value.startswith("/*!") or value.startswith("/**") and not value.startswith("/***"):
                placement = "inner" if value.startswith("/*!") else "outer"
        if comment or placement or doc_depth is not None:
            body_line = line + text.count("\n", start, body_start)
            for offset, row in enumerate(body.split("\n")):
                tag = TAG.search(row)
                if not tag and doc_depth is not None and row in ("Implements", "Verifies"):
                    tag = TAG.match(text, start)  # A doc expression such as stringify!(Verifies: ...).
                if tag:
                    here = body_line + offset
                    if (in_proofs and depth == 1 and placement == "outer" and tag[1] == "Verifies"
                            and text.endswith("\n    ", 0, start) and value.startswith("///")):
                        placement = "proofs"
                    elif (not placement or depth or start and text[start - 1] != "\n"
                            or not END_OF_LINE.match(text, end)):
                        raise ValueError(f"{location(path, here)}: unsupported {tag[1]} placement")
                    yield here, line + value.count("\n"), placement, row
        if not comment:
            if value in ("(", "[", "{"):
                if depth == 0 and value == "{" and path in PROTOCOL_PROOFS:
                    # Only these two files use a module-level Kani guard for tagged functions.
                    header = "#[cfg(kani)]\nmod proofs {"
                    in_proofs = (end == len(header) and text.startswith(header)
                                 or text.endswith("\n" + header, 0, end))
                depth += 1
                if value == "[" and previous in ("#", "#!") and attr_depth is None:
                    attr_depth = depth
            elif value in (")", "]", "}"):
                if depth == attr_depth:
                    attr_depth = None
                if depth == doc_depth:
                    doc_depth = None
                depth -= 1
                if depth == 0:
                    in_proofs = False
            elif value == "doc" and attr_depth is not None:
                doc_depth = depth
            elif value == "," and depth == doc_depth:
                doc_depth = None
            previous = "#!" if previous == "#" and value == "!" else value
        line += value.count("\n")
        pos = end


def module_item(package, local):
    parts = list(local.with_suffix("").parts[1:])
    if parts[-1] in ("mod", "lib"):
        parts.pop()
    return "::".join([package, *parts])


def collect(package, path, text):
    # Package sources and their conventional test targets are the only placements
    # for which this record knows the module or target name.
    local = Path(*path.parts[2:])
    if package == "critx-wire" and path in FROZEN_WIRE_MODULES:
        yield "Implements", FROZEN_WIRE_MODULES[path], module_item(package, local)
    text = text.replace("\r\n", "\n")
    lines = text.split("\n")
    for line_number, end_line, placement, line in tagged_comments(text, path):
        tags = list(TAG.finditer(line))
        kind = tags[0][1]
        where = location(path, line_number)
        if any(tag[1] != kind for tag in tags):
            raise ValueError(f"{where}: mixed tag kinds")
        test_target = len(local.parts) == 2 and local.parts[0] == "tests"
        top_level = placement == "outer" and (test_target or local in (Path("src/lib.rs"), Path("src/formal.rs")))
        if package and kind == "Implements" and placement == "inner" and local.parts[:1] == ("src",):
            item = module_item(package, local)
        elif package and kind == "Verifies" and (top_level or placement == "proofs"):
            # Consume only adjacent docs and attributes, never a different Rust item.
            indent = "    " if placement == "proofs" else ""
            decl = re.match(rf"(?:^{indent}(?:///[^\n]*|#\[[^\]]*\])\n)*^{indent}fn (\w+)\(",
                            "\n".join(lines[end_line:]), re.MULTILINE)
            attributes = {row.removeprefix(indent) for row in decl[0].splitlines()} if decl else set()
            if placement == "proofs" or local == Path("src/formal.rs"):
                guarded = placement == "proofs" or "#[cfg(kani)]" in attributes
                if not guarded or "#[kani::proof]" not in attributes:
                    raise ValueError(f"{where}: expected a tagged Kani harness")
            elif not decl or "#[test]" not in attributes:
                raise ValueError(f"{where}: expected a tagged test")
            module = f"{local.stem}::proofs" if placement == "proofs" else local.stem
            item = f"{package}::{module}::{decl[1]}"
        else:
            raise ValueError(f"{where}: unsupported {kind} placement")
        previous = None
        for i, tag in enumerate(tags):
            stop = tags[i + 1].start() if i + 1 < len(tags) else len(line)
            for ident in line[tag.end():stop].partition(".")[0].split(","):
                ident = ident.strip()
                if (kind == "Implements" and ident == "DD-04" and
                        package == "critx-wire" and path in FROZEN_WIRE_SOURCES):
                    ident = "FND-01"
                if not re.fullmatch(TAG_IDS[kind], ident):
                    raise ValueError(f"{where}: invalid {kind} identifier; use a Foundation ID")
                # Compare decimal suffixes numerically without parsing arbitrary integers.
                prefix, _, suffix = ident.rpartition("-")
                if kind == "Verifies" and ident != criterion_id(prefix, suffix.lstrip("0")):
                    raise ValueError(f"{where}: invalid Verifies identifier; use a Foundation ID")
                order = (prefix, len(suffix), suffix)
                if previous is not None and order <= previous:
                    raise ValueError(f"{where}: {kind} identifiers must be in ascending order")
                previous = order
                yield kind, ident, item


def check(groups, criteria, links):
    modules = {key: set() for key in groups}
    tests = {key: set() for key in criteria}
    for kind, ident, item in links:
        dest = modules if kind == "Implements" else tests
        if ident not in dest:
            raise ValueError(f"undefined {kind} identifier {ident[:64]} in {ascii(item[:256])}")
        dest[ident].add(item)
    for key, found in modules.items():
        if not found or found != groups[key]:
            diff = min(found ^ groups[key], default="(no module)")
            raise ValueError(f"{key[:64]}: module tags differ from {RECORD} at {ascii(diff[:256])}")
        write_result(f"{key}: {', '.join(sorted(found))}")
    for tag, (group, acceptance, strength) in criteria.items():
        named = set(re.findall(r"`([\w-]+::\w+(?:::\w+)+)`", acceptance))
        if not named or named != tests[tag] or acceptance.startswith("Not traced in this repository: "):
            diff = min(named ^ tests[tag], default="the acceptance text")
            raise ValueError(f"{tag[:64]}: verifying test tags differ from {RECORD} at {ascii(diff[:256])}")
        write_result(f"{tag} ({group}, {strength}): {', '.join(sorted(named))}")


def binding(key, data):
    return {"key": key.as_posix(), "byte_len": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def check_import(record, expected):
    try:
        rows = json.loads(record)["requirements"]
        imported = {row["id"]: row["strength"] for row in rows}
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise ValueError("ReGen requirement-set: expected JSON requirements with IDs and strengths") from error
    if len(rows) != len(expected) or imported.keys() != expected.keys():
        raise ValueError("imported IDs differ from the record")
    for ident, strength in expected.items():
        if imported[ident] != strength:
            raise ValueError(f"{ident}: expected imported strength {strength}")


def examine(regen, cert, originals, criteria, receipts=None):
    aliases = {tag: {"id": alias_id(tag)} for tag in criteria}
    files = originals | {Path("aliases.json"): json.dumps(aliases, sort_keys=True).encode()}
    scratch = Path(tempfile.gettempdir()).resolve()
    with tempfile.TemporaryDirectory(dir=ROOT.parent if scratch.is_relative_to(ROOT) else scratch) as tmp:
        root = Path(tmp).resolve()
        for key, data in files.items():
            (root / key).parent.mkdir(parents=True, exist_ok=True)
            (root / key).write_bytes(data)
        record = subprocess.check_output([regen, "requirement-set", "--root", str(root), "--input",
                                          RECORD.as_posix(), "--format", "markdown",
                                          "--mapping", "aliases.json", "--emit", "set"], cwd=root)
        if receipts is not None:
            receipts.mkdir()
            (receipts / "aliases.json").write_bytes(files[Path("aliases.json")])
            (receipts / "set.json").write_bytes(record)
        expected = {aliases[tag]["id"]: strength for tag, (_, _, strength) in criteria.items()}
        check_import(record, expected)
        write_result(f"Imported {len(expected)} requirements: " +
                     ", ".join(f"{ident} ({strength})" for ident, strength in expected.items()))
        (root / "set.json").write_bytes(record)
        files[Path("set.json")] = record
        policy = {"format": "critx-cert-policy/1", "release": "CritX Foundation", "criteria": [
            {"id": "source", "check": "binding_field_equals", "path": "set.json", "pointer": "/sources",
             "expected": [binding(RECORD, files[RECORD])]},
            {"id": "aliases", "check": "binding_field_equals", "path": "set.json", "pointer": "/mapping",
             "expected": binding(Path("aliases.json"), files[Path("aliases.json")])},
        ]}
        policy_key = Path("policy.json")
        files[policy_key] = json.dumps(policy).encode()
        (root / policy_key).write_bytes(files[policy_key])
        # CERT 0.2.0 requires its historical release token. Bind both policies
        # in the audit and select the encoding before assessment, never on failure.
        version = subprocess.run([cert, "--version"], capture_output=True, check=False)
        if version.returncode == 0 and version.stdout.strip() == b"critx-cert 0.2.0":
            policy_key = Path("policy-cert-0.2.0.json")
            files[policy_key] = json.dumps(policy | {"release": "Hephaestus"}).encode()
            (root / policy_key).write_bytes(files[policy_key])
            write_result("CERT 0.2.0: assessing the CritX Foundation criteria with release token Hephaestus")
        entries = [binding(key, files[key]) for key in sorted(files, key=Path.as_posix)]
        inventory = root / "inventory.json"
        inventory.write_text(json.dumps({"format": "critx.inventory/1", "entries": entries}), encoding="utf-8")
        if receipts is not None:
            (receipts / inventory.name).write_bytes(inventory.read_bytes())
            for key in {Path("policy.json"), policy_key}:
                (receipts / key).write_bytes(files[key])
        for operation, arguments in (
            ("audit", [str(inventory)]),
            ("assess", ["--input", str(inventory), "--policy", policy_key.as_posix()]),
        ):
            command = [cert, operation, *arguments, "--format"]
            if receipts is None:
                subprocess.run([*command, "text"], check=True)
            else:
                with (receipts / f"cert-{operation}.json").open("xb") as output:
                    subprocess.run([*command, "json"], stdout=output, check=True)


def main() -> None:
    parser = TraceParser(prog="check_trace.py", description=__doc__)
    parser.add_argument("--regen", type=Path, help="requirement-set importer executable")
    parser.add_argument("--cert", type=Path, help="inventory examiner executable")
    parser.add_argument("--receipts", type=Path, help="new directory for import and CERT records")
    args = parser.parse_args()
    if bool(args.regen) != bool(args.cert) or (args.receipts and not args.regen):
        parser.error("supply both --regen and --cert, or neither")
    originals = {RECORD: (ROOT / RECORD).read_bytes()}
    groups, criteria = definitions(decode(RECORD, originals[RECORD]))
    links = []
    packages = {}
    for group in ("crates", "fixtures"):
        for manifest in (ROOT / group).glob("*/Cargo.toml"):
            path = manifest.relative_to(ROOT)
            try:
                package = tomllib.loads(decode(path, manifest.read_bytes()))["package"]["name"]
            except (tomllib.TOMLDecodeError, KeyError, TypeError, RecursionError) as error:
                raise ValueError(f"{location(path, 1)}: check TOML and package.name") from error
            if not isinstance(package, str) or not re.fullmatch(r"[\w-]+", package):
                raise ValueError(f"{location(path, 1)}: invalid package.name")
            packages[path.parent] = package
    # Check new modules and tests before staging. Ignore rules apply only to
    # untracked files, so they cannot remove an existing source from the audit.
    sources = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.rs"],
        cwd=ROOT,
    )
    for name in sources.split(b"\0"):
        if not name:
            continue
        path = Path(os.fsdecode(name))
        if {"target", ".dd-12"}.intersection(path.parts[:-1]):
            continue
        data = (ROOT / path).read_bytes()
        tagged = list(collect(packages.get(Path(*path.parts[:2])), path, decode(path, data)))
        if tagged:
            links.extend(tagged)
            originals[path] = data
    check(groups, criteria, links)
    if args.regen:
        examine(args.regen.resolve(), args.cert.resolve(), originals, criteria, args.receipts)


def decode(path: Path, data: bytes) -> str:
    try:
        return data.decode("utf-8-sig" if path.suffix == ".rs" else "utf-8")
    except UnicodeDecodeError as error:
        line = data.count(b"\n", 0, error.start) + 1
        raise ValueError(f"{location(path, line)}: expected UTF-8") from error


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        operation = {"ls-files": "Git file list", "requirement-set": "ReGen import",
                     "audit": "CERT audit", "assess": "CERT assessment"}[exc.cmd[1]]
        sys.exit(f"trace: error: {operation} failed (status {exc.returncode}); check its diagnostics and inputs")
    except OSError as exc:
        sys.exit(f"trace: error: cannot access input, scratch directory, receipts or executable: {exc.strerror}; "
                 "check paths, permissions and free space")
    except ValueError as exc:
        sys.exit(f"trace: error: {exc}; check the requirement record and source tags")
