from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import signal
import unittest

import runpy
import subprocess
import sys

# Load the adjacent script without relying on sys.path or writing bytecode.
trace = runpy.run_path(str(Path(__file__).with_name("check_trace.py")))
check, collect, definitions = (trace[name] for name in ("check", "collect", "definitions"))
RECORD, ROOT = trace["RECORD"], trace["ROOT"]


class TraceRefusals(unittest.TestCase):
    def test_group_heading_requires_balanced_backticks(self):
        record = "### {} — example\n| FND-01-1 | first | scenario | V2 |"
        self.assertEqual(definitions(record.format("`FND-01`")), definitions(record.format("FND-01")))
        for heading in ("`FND-01", "FND-01`"):
            with self.subTest(heading=heading), self.assertRaisesRegex(ValueError, "expected group FND-01"):
                definitions(record.format(heading))

    def test_plain_monospace_and_badged_strengths(self):
        record = """### `FND-01` — example
| ID | Shall | Acceptance | Strength |
| --- | --- | --- | --- |
| FND-01-1 | first | scenario | V2 |
| FND-01-2 | second | systematic | `V3` |
| FND-01-3 | third | bounded | ![](ranks/v4.svg) `V4` |
| FND-01-4 | fourth | tied | ![](ranks/v5.svg) `V5` |"""
        _, criteria = definitions(record)
        self.assertEqual([strength for _, _, strength in criteria.values()], ["V2", "V3", "V4", "V5"])
        for bad in ("", "V0", "V6", "V4 V5", "`V4", "V4`", "![](ranks/v4.svg)",
                    "![](ranks/v5.svg) `V2`", "![](ranks/v2.svg) V2",
                    "![](ranks/v2.svg) ![](ranks/v2.svg) `V2`", "![](ranks/v2.svg) `V2` extra"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "expected strength"):
                definitions(record.replace("![](ranks/v4.svg) `V4`", bad))

    def test_import_aliases_keep_group_padding_only(self):
        alias_id = trace["alias_id"]
        self.assertEqual(alias_id("FND-01-1"), "REQ-FND01-1")
        self.assertEqual(alias_id("FND-08-01"), "REQ-FND08-1")
        _, criteria = definitions((ROOT / RECORD).read_text(encoding="utf-8"))
        aliases = {alias_id(tag) for tag in criteria}
        self.assertEqual(len(criteria), 41)
        self.assertEqual(len(aliases), len(criteria))
        for alias in aliases:
            self.assertRegex(alias, r"^REQ-FND[0-9]{2}-[1-9][0-9]*$")

    def test_requirement_after_verification_strengths_has_no_group(self):
        record = (ROOT / RECORD).read_text(encoding="utf-8")
        row = next(line for line in record.splitlines() if line.startswith("| FND-09-04 |"))
        with self.assertRaisesRegex(ValueError, "missing group for requirement"):
            definitions(record.replace(row, "") + "\n" + row)

    def test_requirement_cannot_resume_after_table_ends(self):
        record = (ROOT / RECORD).read_text(encoding="utf-8")
        row = "| FND-09-04 |"
        for boundary in ("", "Trailing prose.", "#### Notes", "##### Notes"):
            with self.subTest(boundary=boundary), self.assertRaisesRegex(ValueError, "missing group for requirement"):
                definitions(record.replace(row, boundary + "\n" + row))

    def test_import_preserves_strength_per_id(self):
        expected = {"REQ-FND01-1": "V4", "REQ-FND01-2": "V5"}
        first, second = ({"id": ident, "strength": strength} for ident, strength in expected.items())
        check_import = trace["check_import"]
        check_import(json.dumps({"requirements": [second, first]}), expected)
        for rows in ([first, first, second], [first, {"id": second["id"]}],
                     [first | {"strength": "V5"}, second | {"strength": "V4"}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check_import(json.dumps({"requirements": rows}), expected)

    def test_duplicate_definition(self):
        record = (ROOT / RECORD).read_text(encoding="utf-8")
        row = next(line for line in record.splitlines() if line.startswith("| FND-"))
        with self.assertRaisesRegex(ValueError, "duplicate requirement"):
            definitions(record.replace(row, row + "\n" + row))
        heading = next(line for line in record.splitlines() if line.startswith("### `FND-"))
        with self.assertRaisesRegex(ValueError, "duplicate group"):
            definitions(record.replace(heading, heading + "\n" + heading))

    def test_contiguous_foundation_ids(self):
        record = (ROOT / RECORD).read_text(encoding="utf-8")
        for before, after in (
            ("### `FND-01`", "### `FND-02`"),
            ("### `FND-02`", "### `FND-03`"),
            ("| FND-01-1", "| FND-01-01"),
            ("| FND-01-2", "| FND-01-3"),
            ("| FND-02-1", "| FND-02-4"),
            ("| FND-03-1", "| FND-02-4"),
        ):
            with self.subTest(after=after), self.assertRaisesRegex(ValueError, "expected"):
                definitions(record.replace(before, after, 1))

    def test_only_frozen_wire_modules_keep_the_legacy_tag(self):
        body = "//! Implements: DD-04."
        for name in ("artifacts", "inventory"):
            path = Path(f"crates/critx-wire/src/{name}.rs")
            self.assertEqual(list(collect("critx-wire", path, body)),
                             [("Implements", "FND-01", f"critx-wire::{name}")])
        for package, name in (("critx-wire", "native"), ("critx-protocol", "artifacts")):
            with self.subTest(package=package), self.assertRaisesRegex(ValueError, "invalid Implements"):
                list(collect(package, Path(f"crates/{package}/src/{name}.rs"), body))

    def test_frozen_wire_modules_without_tags(self):
        for name in ("bounded", "digest", "format", "json", "native", "kernel", "packet"):
            directory = name in ("kernel", "packet")
            group = "FND-03" if directory else "FND-02"
            path = Path("crates/critx-wire/src") / (f"{name}/mod.rs" if directory else f"{name}.rs")
            with self.subTest(path=path):
                body = (ROOT / path).read_text(encoding="utf-8")
                self.assertEqual(list(collect("critx-wire", path, body)),
                                 [("Implements", group, f"critx-wire::{name}")])
                self.assertEqual(list(collect("other", path, body)), [])
        self.assertEqual(list(collect("critx-wire", Path("crates/critx-wire/tests/native.rs"), "")), [])

    def test_tags_use_the_right_kind_and_numeric_order(self):
        with self.assertRaisesRegex(ValueError, "invalid Implements"):
            list(collect("pkg", Path("crates/pkg/src/lib.rs"), "//! Implements: FND-01-1"))
        path = Path("crates/pkg/tests/suite.rs")
        body = "/// Verifies: {}.\n#[test]\nfn case() {{}}"
        for ids in ("FND-01", "FND-00-1", "FND-1-1", "FND-01-0", "FND-01-01",
                    "FND-08-1", "FND-09-00", "FND-03-2, FND-01-3", "FND-01-1, FND-01-1"):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                list(collect("pkg", path, body.format(ids)))
        links = collect("pkg", path, body.format("FND-08-09, FND-08-10, FND-09-01"))
        self.assertEqual([ident for _, ident, _ in links], ["FND-08-09", "FND-08-10", "FND-09-01"])
        links = collect("pkg", path, body.format("FND-01-9, FND-01-10, FND-02-1"))
        self.assertEqual([ident for _, ident, _ in links], ["FND-01-9", "FND-01-10", "FND-02-1"])

    def test_missing_or_misdirected_links(self):
        modules = {"FND-01": {"crate::model"}}
        criteria = {"FND-01-1": ("FND-01", "`crate::suite::case` checks the selected bytes.", "V2")}
        module = ("Implements", "FND-01", "crate::model")
        test = ("Verifies", "FND-01-1", "crate::suite::case")
        for links, reason in [([module, ("Verifies", "missing", test[2])], "undefined"),
                              ([test], "module tags"), ([module], "verifying test"),
                              ([module, (*test[:2], "crate::other::case")], "verifying test")]:
            with self.subTest(links=links), redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, reason):
                check(modules, criteria, links)
        reason = "Not traced in this repository: `crate::suite::case` does not set the field."
        with redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, "verifying test"):
            check(modules, {"FND-01-1": ("FND-01", reason, "V2")}, [module, test])
        with redirect_stdout(StringIO()), self.assertRaisesRegex(ValueError, "verifying test"):
            check(modules, {"FND-01-1": ("FND-01", "Not traced in this repository: no test.", "V2")}, [module])

    def test_tag_on_helper_is_not_the_next_test(self):
        body = "/// Verifies: FND-01-1\nfn helper() {}\n#[test]\nfn case() {}"
        with self.assertRaisesRegex(ValueError, "expected a tagged test"):
            list(collect("crate", Path("crates/crate/tests/suite.rs"), body))

    def test_harness_tags_require_the_proof_and_configuration(self):
        body = "/// Verifies: FND-10-06\n#[cfg(kani)]\n#[kani::proof]\n#[kani::unwind(1)]\nfn bound() {}"
        path = Path("crates/pkg/src/formal.rs")
        self.assertEqual(list(collect("pkg", path, body)), [("Verifies", "FND-10-06", "pkg::formal::bound")])
        for attribute in ("#[cfg(kani)]", "#[kani::proof]"):
            with self.assertRaisesRegex(ValueError, "expected a tagged Kani harness"):
                list(collect("pkg", path, body.replace(attribute + "\n", "")))

    def test_protocol_proof_modules_keep_their_qualified_names(self):
        body = """#[cfg(kani)]
mod proofs {
    /// Verifies: FND-07-5.
    #[kani::proof]
    #[kani::unwind(1)]
    fn replay() {}
}"""
        for module in ("formal", "verification"):
            path = Path(f"crates/critx-protocol/src/{module}.rs")
            self.assertEqual(list(collect("critx-protocol", path, body)),
                             [("Verifies", "FND-07-5", f"critx-protocol::{module}::proofs::replay")])
            for altered in (body.replace("#[cfg(kani)]", "// #[cfg(kani)]"),
                            body.replace("#[kani::proof]", "#[test]"),
                            body.replace("mod proofs", "mod other")):
                with self.subTest(body=altered), self.assertRaises(ValueError):
                    list(collect("critx-protocol", path, altered))
        with self.assertRaisesRegex(ValueError, "unsupported Verifies"):
            list(collect("critx-protocol", Path("crates/critx-protocol/src/lib.rs"), body))

    def test_unsupported_placements_report_file_and_line(self):
        for file, body, line, reason in (
            ("crates/pkg/tests/suite.rs", "//! Implements: FND-01", 1, "unsupported Implements"),
            ("crates/pkg/src/lib.rs", "/// Implements: FND-01", 1, "unsupported Implements"),
            ("crates/pkg/tests/suite.rs", "    /// Verifies: FND-01-3", 1, "unsupported Verifies"),
            ("crates/pkg/src/lib.rs", "//! Implements: FND-01 Verifies: FND-01-3", 1, "mixed tag kinds"),
            ("fuzz/build.rs", "fn main() {} // Verifies: FND-01-3", 1, "unsupported Verifies"),
            ("crates/pkg/proofs/kani/lib.rs", "/// Verifies: FND-01-3", 1, "unsupported Verifies"),
            ("example.rs", "/** outer /* nested */\n/// Verifies: FND-01-3\n*/", 2, "unsupported Verifies"),
            ("example.rs", "/*! Implements: FND-01 */", 1, "unsupported Implements"),
            ("example.rs", '#![doc = r#\"line one\n//! Implements: FND-01\"#]', 2, "unsupported Implements"),
            ("example.rs", '#[cfg_attr(test, doc = \"Verifies: FND-01-3\")]', 1, "unsupported Verifies"),
            ("example.rs", '#[doc = stringify!(Verifies: FND-01-3)]', 1, "unsupported Verifies"),
            ("crates/pkg/src/lib.rs", "mod nested {\n//! Implements: FND-01\n}", 2, "unsupported Implements"),
        ):
            with self.subTest(file=file, body=body), self.assertRaises(ValueError) as error:
                list(collect("pkg", Path(file), body))
            suffix = " placement" if reason.startswith("unsupported") else ""
            self.assertEqual(str(error.exception), f"{file}:{line}: {reason}{suffix}")

    def test_malformed_record_reports_line_not_payload(self):
        with self.assertRaises(ValueError) as error:
            definitions("### FND-01 — example\n| other | secret\x1b[2J | text | must |")
        self.assertIn("requirements.md:2", str(error.exception))
        self.assertNotIn("secret", str(error.exception))
        with self.assertRaises(ValueError) as error:
            list(collect("pkg", Path("crates/pkg/src/a\nb.rs"), "//! Implements: secret\x1b[2J"))
        self.assertIn(r"a\nb.rs:1", str(error.exception))
        self.assertNotIn("secret", str(error.exception))

    def test_usage_does_not_repeat_arguments(self):
        result = subprocess.run([sys.executable, "-B", "ci/check_trace.py", "--private\n\x1b[2J"],
                                cwd=ROOT, capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"--regen", result.stderr)
        self.assertNotIn(b"private", result.stderr)

    def test_receipts_require_import_tools(self):
        result = subprocess.run([sys.executable, "-B", "ci/check_trace.py", "--receipts", "receipts"],
                                cwd=ROOT, capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"--regen and --cert", result.stderr)

    @unittest.skipUnless(hasattr(signal, "SIGXFSZ"), "requires a process file size limit")
    def test_scratch_write_failure_is_not_stdout(self):
        import resource

        def limit_files():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (64, 64))

        # Only regular files are limited; the trace still reaches the pipe.
        result = subprocess.run([sys.executable, "-B", "ci/check_trace.py",
                                 "--regen", sys.executable, "--cert", sys.executable],
                                cwd=ROOT, capture_output=True, preexec_fn=limit_files, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"FND-", result.stdout)
        self.assertIn(b"scratch directory", result.stderr)
        self.assertNotIn(b"stdout", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    @unittest.skipUnless(Path("/dev/full").exists(), "requires a full output device")
    def test_stdout_write_failure_keeps_status(self):
        for args in ([], ["--help"]):
            with self.subTest(args=args), open("/dev/full", "wb") as sink:
                result = subprocess.run([sys.executable, "-B", "ci/check_trace.py", *args],
                                        cwd=ROOT, stdout=sink, stderr=subprocess.PIPE, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"stdout", result.stderr)
                self.assertNotIn(b"scratch", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

    def test_literal_is_not_a_tag(self):
        body = '//! Implements: FND-03\nconst TEXT: &str = r#"example:\n//! Implements: FND-01"#;'
        self.assertEqual(list(collect("pkg", Path("crates/pkg/src/model.rs"), body)),
                         [("Implements", "FND-03", "pkg::model")])

    def test_block_and_attribute_docs(self):
        for doc in ('/*! Implements: FND-01 */', '#![doc = r#"Implements: FND-01"#]'):
            self.assertEqual(list(collect("pkg", Path("crates/pkg/src/model.rs"), doc)),
                             [("Implements", "FND-01", "pkg::model")])
        for doc in ('/**\n * Verifies: FND-01-3\n */', '#[doc = "Verifies: FND-01-3"]'):
            body = doc + "\n#[test]\nfn case() {}"
            self.assertEqual(list(collect("pkg", Path("crates/pkg/tests/suite.rs"), body)),
                             [("Verifies", "FND-01-3", "pkg::suite::case")])


if __name__ == "__main__":
    unittest.main()
