"""Release protocol tests use synthetic GitHub responses and a loopback registry."""
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import ANY, patch

from ci import release as r

VERSION = "0.4.0"
COMMIT = "a" * 40
COMMON = dict(version=VERSION, mode="rehearse", commit=COMMIT, workflow_sha256="b" * 64, correlation="c" * 64 + "-1")
CHILDREN = ("crate:critx-wire@0.4.0", "crate:critx-protocol@0.4.0")
PUBLISH = {**COMMON, "mode": "publish", "bundle": "42/7", "expires": "2099-12-01T10:00:00Z",
           "inventory_sha256": "d" * 64, "children": ",".join(CHILDREN)}
RUN = dict(id=45, event="push", head_sha=COMMIT, status="completed", conclusion="success")
JOBS = [dict(name=t, status="completed", conclusion="success")
        for t in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc")]


def context(ref="refs/tags/v0.4.0"):
    return dict(GITHUB_REF=ref, GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1", GITHUB_RUN_ID="19",
                GITHUB_REPOSITORY=r.REPOSITORY, GITHUB_WORKFLOW_REF=f"{r.REPOSITORY}/{r.WORKFLOW}@{ref}",
                GITHUB_SHA=COMMIT, GITHUB_WORKFLOW_SHA=COMMIT)


class DispatchTests(unittest.TestCase):
    def test_selects_only_ordered_foundation_children(self):
        for change in (dict(mode="push"), dict(version="v0.4.0"), dict(correlation="x"), dict(commit="0" * 39),
                       dict(workflow_sha256="A" * 64), dict(bundle="42/0"), dict(draft="42"), dict(unknown=""),
                       dict(expires="2099-01-01"), dict(children=""), dict(children="crate:other@0.4.0"),
                       dict(children=CHILDREN[0] + "," + CHILDREN[0]), dict(children=",".join(reversed(CHILDREN))),
                       dict(rebuild="critx-wire-0.4.1.crate"), dict(rebuild="../critx-wire-0.4.0.crate")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                r.parse_dispatch({**PUBLISH, **change})
        self.assertEqual(r.parse_dispatch(dict(PUBLISH, children=CHILDREN[1], draft=None)).children, CHILDREN[1:])
        self.assertEqual(r.parse_dispatch(dict(COMMON, rebuild=None)).rebuild, ())
        with self.assertRaises(ValueError):
            r.parse_dispatch(dict(COMMON, bundle="42/7"))

    def test_dispatch_ref_and_run_binding(self):
        publish, rehearse = map(r.parse_dispatch, (PUBLISH, COMMON))
        r.check_run_context(publish, context())
        for ref in ("refs/heads/main", "refs/heads/ci/all/test"):
            r.check_run_context(rehearse, context(ref))
            with self.assertRaises(ValueError):
                r.check_run_context(publish, context(ref))
        for ref in ("refs/tags/v0.4.0", "refs/heads/ci/linux/test", "refs/heads/ci/all/"):
            with self.assertRaises(ValueError):
                r.check_run_context(rehearse, context(ref))
        for key in ("GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_NAME", "GITHUB_WORKFLOW_REF", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.check_run_context(publish, {**context(), key: "2"})
        with self.assertRaisesRegex(ValueError, "expiry"):
            r.check_run_context(r.parse_dispatch(dict(PUBLISH, expires="2001-01-01T00:00:00Z")), context())

    def test_peels_remote_tag(self):
        tag = {"object": {"type": "tag", "sha": "d" * 40}}
        commit = {"object": {"type": "commit", "sha": COMMIT}}
        with patch.object(r, "github", side_effect=[tag, commit, tag, {"object": dict(type="commit", sha="e" * 40)}]):
            r.check_tag(r.parse_dispatch(PUBLISH))
            with self.assertRaisesRegex(ValueError, "tag differs"):
                r.check_tag(r.parse_dispatch(PUBLISH))

    def test_ci_requires_one_successful_non_pr_matrix(self):
        runs = [dict(RUN, event="pull_request"), dict(RUN, conclusion="failure"), dict(RUN, head_sha="d" * 40)]
        with patch.object(r, "github", return_value={"workflow_runs": runs}) as github:
            self.assertIsNone(r.full_matrix(COMMIT))
            self.assertEqual(github.call_count, 1)
        for jobs in (JOBS[:1], JOBS[1:] + [dict(JOBS[0], conclusion="skipped")],
                     JOBS[1:] + [dict(JOBS[0], status="queued")]):
            with patch.object(r, "github", side_effect=[{"workflow_runs": [RUN, dict(RUN, id=46)]},
                                                       {"jobs": jobs}, {"jobs": JOBS[1:]}]):
                self.assertIsNone(r.full_matrix(COMMIT))
        skipped = [dict(RUN, event="pull_request")] * 100
        with patch.object(r, "github", side_effect=[{"workflow_runs": skipped}, {"workflow_runs": [RUN]},
                                                   {"jobs": JOBS}]) as github:
            self.assertEqual(r.full_matrix(COMMIT), 45)
            self.assertIn("page=2", github.call_args_list[1].args[0])
        with patch.object(r, "github", return_value={"workflow_runs": skipped}) as github:
            self.assertIsNone(r.full_matrix(COMMIT))
            self.assertEqual(github.call_count, 10)

    def test_gate_records_parallel_ci_but_blocks_publish(self):
        commit = r.git("rev-parse", "HEAD").decode().strip()
        digest = r.sha256(r.git("cat-file", "blob", f"{commit}:{r.WORKFLOW}"))
        fields = dict(commit=commit, workflow_sha256=digest)
        with (tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, GITHUB_OUTPUT=tmp + "/out"),
              patch.object(r, "workspace_version", return_value=VERSION), patch.object(r, "check_tag"),
              patch.object(r, "full_matrix", return_value=None) as matrix,
              redirect_stdout(io.StringIO()) as log):
            r.gate(r.parse_dispatch(dict(COMMON, **fields)))
            self.assertIn("alongside CI", log.getvalue())
            self.assertEqual(Path(tmp, "out").read_text(), "crates=false\nrebuild_crates=false\n")
            publish = r.parse_dispatch(dict(PUBLISH, **fields, rebuild=f"critx-wire-{VERSION}.crate"))
            with self.assertRaisesRegex(ValueError, "workflow SHA-256"):
                r.gate(r.parse_dispatch(dict(PUBLISH, commit=commit)))
            with self.assertRaisesRegex(ValueError, "standalone"):
                r.gate(publish)
            matrix.return_value = 22
            r.gate(publish)
            self.assertTrue(Path(tmp, "out").read_text().endswith("crates=true\nrebuild_crates=true\n"))


def archive(name, wire=None, extra=()):
    manifest = f"""[package]
name = "{name}"
version = "{VERSION}"
rust-version = "1.98"
license = "SUL-1.0"
repository = "https://github.com/{r.REPOSITORY}"
description = "Test"
readme = "README.md"
[features]
default = []
"""
    lock = f'[[package]]\nname = "{name}"\nversion = "{VERSION}"\n'
    if wire:
        manifest += f'[dependencies.critx-wire]\nversion = "={VERSION}"\ndefault-features = false\n'
        lock += (f'[[package]]\nname = "critx-wire"\nversion = "{VERSION}"\n'
                 f'source = "{r.SOURCE}"\nchecksum = "{wire}"\n')
    files = {"Cargo.toml": manifest, "Cargo.lock": lock, "README.md": "Test readme", "src/lib.rs": "",
             "LICENSE": "Test license", "NOTICE.md": "",
             ".cargo_vcs_info.json": json.dumps({"git": {"sha1": COMMIT}, "path_in_vcs": f"crates/{name}"})}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, content in [*files.items(), *extra]:
            item = tarfile.TarInfo(f"{name}-{VERSION}/{path}")
            item.size = len(content)
            tar.addfile(item, io.BytesIO(content.encode()))
    return buf.getvalue()


WIRE, PROTOCOL = (r.crate_key(n, VERSION) for n in r.CRATES)


class SealedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sealed = self.root / "sealed"
        self.sealed.mkdir()
        wire = archive("critx-wire")
        self.data = {WIRE: wire, PROTOCOL: archive("critx-protocol", r.sha256(wire))}
        for key, data in self.data.items():
            (self.sealed / key).write_bytes(data)
        with patch.object(r, "workspace_version", return_value=VERSION):
            digest = r.make_inventory(self.sealed, VERSION, COMMIT, r.REPOSITORY, [PROTOCOL])
        self.raw = (self.sealed / r.INVENTORY).read_bytes()
        self.inputs = dict(PUBLISH, inventory_sha256=digest, rebuild=PROTOCOL)
        self.dispatch = r.parse_dispatch(self.inputs)


class InventoryTests(SealedTest):
    def test_inventory_and_crate_metadata(self):
        inv, archives, metas = r.load_sealed(self.sealed, self.dispatch)
        self.assertEqual(inv["format"], "regen.release-inventory/1")
        self.assertEqual([c["id"] for c in inv["children"]], list(CHILDREN))
        self.assertEqual(archives, self.data)
        self.assertEqual(metas[WIRE]["readme"], "Test readme")
        wire, = metas[PROTOCOL]["deps"]
        self.assertEqual(wire["version_req"], "=0.4.0")
        self.assertFalse(wire["default_features"])
        self.assertEqual(wire["kind"], "normal")

    def test_rejects_misbound_or_ambiguous_inventory(self):
        for change in (lambda d: d.update(repository="elsewhere/project"), lambda d: d.update(extra=True),
                       lambda d: d["files"][0].update(length=True), lambda d: d["files"][1].update(key="../a"),
                       lambda d: d["files"][1].update(reproducible=1), lambda d: d["children"].reverse(),
                       lambda d: d["children"][1].update(cksum="f" * 64), lambda d: d["children"].pop()):
            inv = json.loads(self.raw)
            change(inv)
            with self.assertRaises(ValueError):
                r.load_inventory(json.dumps(inv).encode())
        with self.assertRaises(ValueError):
            r.load_inventory(self.raw.replace(b'"format":', b'"format":1,"format":'))
        with self.assertRaisesRegex(ValueError, "digest"):
            r.load_inventory(self.raw + b" ", self.dispatch)
        with self.assertRaisesRegex(ValueError, "rebuild"):
            r.load_inventory(self.raw, r.parse_dispatch(dict(PUBLISH, inventory_sha256=r.sha256(self.raw))))
        (self.sealed / WIRE).write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "sealed bytes"):
            r.load_sealed(self.sealed, self.dispatch)

    def test_requires_clean_vcs_sealed_lock_and_bounded_regular_files(self):
        for file in ("../escape", "/absolute", "README.md", "readme.md"):
            with self.subTest(file=file), self.assertRaises(ValueError):
                r.archive_files(archive("critx-wire", extra=[(file, "bad")]), "critx-wire", VERSION)
        with patch.object(r.check_packages, "MAX_TAR", 512), self.assertRaisesRegex(ValueError, "expands"):
            r.archive_files(self.data[WIRE], "critx-wire", VERSION)
        with self.assertRaisesRegex(ValueError, "commit"):
            r.check_crate(self.data[WIRE], "critx-wire", VERSION, "0" * 40, {})
        with self.assertRaisesRegex(ValueError, "Unsealed"):
            r.check_crate(self.data[PROTOCOL], "critx-protocol", VERSION, COMMIT, {("critx-wire", VERSION): "0" * 64})

    def test_rejects_short_read_of_final_tar_member(self):
        extractfile = tarfile.TarFile.extractfile

        def short_read(tar, member):
            if member.name.endswith("/last"):
                return io.BytesIO(b"ab")
            return extractfile(tar, member)

        data = archive("critx-wire", extra=[("last", "abc")])
        with patch.object(tarfile.TarFile, "extractfile", short_read), self.assertRaisesRegex(ValueError, "Truncated"):
            r.archive_files(data, "critx-wire", VERSION)

    def test_fetch_only_complete_draft_and_compare_selected_rebuild(self):
        release = dict(id=42, draft=True, tag_name="transfer-42")
        files = {r.INVENTORY: self.raw, **self.data}
        assets = [dict(id=i, name=k, state="uploaded", size=len(v)) for i, (k, v) in enumerate(files.items(), 7)]
        output = self.root / "handoff"
        with patch.object(r, "github", side_effect=[dict(release, draft=False)]), self.assertRaises(ValueError):
            r.fetch_bundle(self.dispatch, output)
        with patch.object(r, "github", side_effect=[release, assets, self.raw, self.data[PROTOCOL],
                                                  b"x" * len(self.data[WIRE])]), self.assertRaisesRegex(ValueError, "sealed"):
            r.fetch_bundle(self.dispatch, output)
        self.assertFalse(output.exists())
        with (patch.object(r, "github", side_effect=[release, assets, self.raw, self.data[PROTOCOL], self.data[WIRE]]),
              redirect_stdout(io.StringIO())):
            r.fetch_bundle(self.dispatch, output)
            (self.sealed / WIRE).unlink()
            r.compare_rebuild(self.dispatch, output, self.sealed)
            (self.sealed / PROTOCOL).write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "differs"):
                r.compare_rebuild(self.dispatch, output, self.sealed)


class RegistryHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, body, status=200):
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.close_connection = True
        if status == 429:
            self.send_header("Retry-After", self.server.retry)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        for name, data in self.server.crates.items():
            checksum = r.sha256(data)
            if self.path == f"/api/v1/crates/{name}":
                return self.reply({"crate": {"id": name}, "versions": [{"num": VERSION, "checksum": checksum}]})
            if self.path == f"/api/v1/crates/{name}/owners":
                return self.reply({"users": [{"login": "owner"}]})
            if self.path == f"/index/cr/it/{name}" and not self.server.lag:
                return self.reply({"name": name, "vers": VERSION, "cksum": checksum})
            if self.path == f"/crates/{name}/{name}-{VERSION}.crate":
                return self.reply(self.server.download or data)
        self.reply({}, 404)

    def do_PUT(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        length, = struct.unpack_from("<I", raw)
        meta = json.loads(raw[4:4 + length])
        size, = struct.unpack_from("<I", raw, 4 + length)
        data = raw[8 + length:]
        self.server.requests.append((self.path, self.headers["Authorization"], meta, size, data))
        status = self.server.statuses.pop(0) if self.server.statuses else 200
        if status == 200:
            self.server.crates[meta["name"]] = data
            self.reply({"ok": True})
        else:
            self.reply({"errors": [{"detail": self.headers["Authorization"]}]}, status)


class RegistryTests(SealedTest):
    def setUp(self):
        super().setUp()
        server = self.server = HTTPServer(("127.0.0.1", 0), RegistryHandler)
        server.crates, server.requests, server.statuses = {}, [], []
        server.lag, server.download, server.retry = False, None, "0"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        self.enterContext(patch.multiple(r, API=base + "/api/v1/crates", INDEX=base + "/index", STATIC=base + "/crates"))
        self.token = "secret-registry-token"
        self.enterContext(patch.dict(os.environ, **context(), CRATES_IO_TOKEN=self.token, CRATES_IO_OWNER="owner",
                                     GH_TOKEN="github-secret", NO_PROXY="127.0.0.1,localhost",
                                     no_proxy="127.0.0.1,localhost"))
        self.enterContext(patch.object(r, "github", return_value={"object": {"type": "commit", "sha": COMMIT}}))
        self.inv, self.archives, self.metas = r.load_sealed(self.sealed, self.dispatch)
        self.stdout = self.enterContext(redirect_stdout(io.StringIO()))

    def publish(self):
        r.publish_crates(self.dispatch, self.inv, self.archives, self.metas, "owner")

    def preflight(self, owner="owner"):
        r.preflight(self.dispatch, self.inv, self.archives, owner)

    def cli(self, *args, **changes):
        with (patch.dict(os.environ, DISPATCH_INPUTS=json.dumps({**self.inputs, **changes})),
              patch.object(sys, "argv", ["release.py", *map(str, args)]), patch.object(r, "check_checkout")):
            r.main()

    def test_preflight_publish_settle_and_resume(self):
        self.cli("preflight", self.sealed)
        self.cli("settle", self.sealed / r.INVENTORY)
        self.assertIn(CHILDREN[0] + "\topen\t", self.stdout.getvalue())
        self.assertEqual(self.server.requests, [])
        self.cli("publish-crates", self.sealed)
        for (path, token, meta, size, data), name in zip(self.server.requests, r.CRATES, strict=True):
            self.assertEqual((path, token, meta["name"], meta["vers"]), ("/api/v1/crates/new", self.token, name, VERSION))
            self.assertEqual(data, self.data[r.crate_key(name, VERSION)])
            self.assertEqual(size, len(data))
        lines = [line.split()[0] for line in self.stdout.getvalue().splitlines() if line[0].isupper()]
        self.assertEqual(lines, "BEGIN START SEND END START SEND END FINISH".split())
        self.cli("preflight", self.sealed)
        self.cli("publish-crates", self.sealed)
        self.assertEqual(len(self.server.requests), 2)
        self.cli("settle", self.sealed / r.INVENTORY)
        log = self.stdout.getvalue()
        self.assertIn(f"FINISH {COMMON['correlation']} crates completed run=19", log)
        for cid in CHILDREN:
            self.assertIn(f"{cid} already-present-identical", log)
            self.assertIn(f"{cid}\tapplied\t", log)

    def test_wire_only_publish_skips_live_consumer_until_protocol_is_indexed(self):
        self.cli("publish-crates", self.sealed, children=CHILDREN[0])
        self.assertEqual(self.server.crates, {"critx-wire": self.data[WIRE]})
        with patch.object(r, "consumer") as consumer:
            self.cli("test-consumer", self.sealed, children=CHILDREN[0])
            consumer.assert_not_called()
            self.assertIn(f"Skipping live consumer test until {CHILDREN[1]} is published.",
                          self.stdout.getvalue().splitlines())

            self.server.crates["critx-protocol"] = self.data[PROTOCOL]
            self.cli("test-consumer", self.sealed, children=CHILDREN[0])
            consumer.assert_called_once_with(ANY, VERSION, self.data, live=True)

    def test_only_live_consumer_can_run_after_dispatch_expiry(self):
        expired = "2001-01-01T00:00:00Z"
        with patch.object(r, "consumer") as consumer:
            self.cli("test-consumer", self.sealed, expires=expired)
            consumer.assert_called_once_with(ANY, VERSION, self.data, live=True)
            with patch.dict(os.environ, GITHUB_RUN_ATTEMPT="2"), self.assertRaisesRegex(ValueError, "interrupted"):
                self.cli("test-consumer", self.sealed, expires=expired)

        for args in (("gate",), ("fetch-bundle", self.root / "handoff"), ("compare-rebuild", self.sealed, self.sealed),
                     ("preflight", self.sealed), ("publish-crates", self.sealed)):
            with self.subTest(action=args[0]), self.assertRaisesRegex(ValueError, "expiry"):
                self.cli(*args, expires=expired)
        self.assertEqual(self.server.requests, [])

    def test_owner_lag_and_other_bytes_block_writes(self):
        self.server.crates["critx-wire"] = self.data[WIRE]
        with self.assertRaisesRegex(ValueError, "OWNER"):
            self.preflight("other")
        self.server.lag = True
        with self.assertRaisesRegex(ValueError, "disagree"):
            self.preflight()
        self.server.lag = False
        self.server.download = b"unexpected"
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            self.preflight()
        self.server.crates["critx-wire"] = b"other"
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.publish()
        self.assertFalse(self.server.requests)
        r.settle(self.sealed / r.INVENTORY)
        self.assertIn(f"{CHILDREN[0]}\theld\t", self.stdout.getvalue())

    def test_rate_limit_rechecks_state_and_respects_budget(self):
        self.server.statuses = [429]
        with patch.object(r.time, "sleep", side_effect=lambda _: self.server.crates.update({"critx-wire": self.data[WIRE]})) as sleep:
            self.publish()
        sleep.assert_called_once_with(1)
        self.assertEqual(len(self.server.requests), 2)
        self.server.crates.clear()
        self.server.statuses = [429]
        self.server.retry = "901"
        with self.assertRaisesRegex(r.Refused, "rate limit"):
            self.publish()
        self.assertEqual(len(self.server.requests), 3)

    def test_expiry_after_connect_prevents_send(self):
        with (patch.object(r, "check_tag"), patch.object(r.Dispatch, "check_expiry", side_effect=ValueError("expired")),
              self.assertRaisesRegex(ValueError, "expired")):
            self.publish()
        self.assertEqual(self.server.requests, [])

    def test_resume_only_protocol_after_wire(self):
        self.dispatch = r.parse_dispatch(dict(PUBLISH, children=CHILDREN[1]))
        with self.assertRaisesRegex(ValueError, "wire dependency"):
            self.preflight()
        self.server.crates["critx-wire"] = self.data[WIRE]
        self.preflight()
        self.publish()
        self.assertEqual([req[2]["name"] for req in self.server.requests], ["critx-protocol"])

    def test_redacts_credentials_and_stops_after_refusal(self):
        self.server.statuses = [403]
        with self.assertRaises(r.Refused):
            self.publish()
        self.assertEqual(len(self.server.requests), 1)
        r.emit(f"{self.token} github-secret")
        log = self.stdout.getvalue()
        self.assertNotIn(self.token, log)
        self.assertNotIn("github-secret", log)
        self.assertIn("*** ***", log)
        self.assertIn(f"END {COMMON['correlation']} {CHILDREN[0]} refused", log)
        self.assertIn(f"FINISH {COMMON['correlation']} crates stopped", log)
