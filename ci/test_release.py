"""Release protocol tests use synthetic GitHub responses and a loopback registry."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ci import release as r

VERSION = "0.4.0"
COMMIT = "a" * 40
COMMON = dict(version=VERSION, mode="rehearse", commit=COMMIT, workflow_sha256="b" * 64, correlation="c" * 64 + "-1")
CHILDREN = ("crate:critx-wire@0.4.0", "crate:critx-protocol@0.4.0")
PUBLISH = {**COMMON, "mode": "publish", "bundle": "42/7", "expires": "2099-12-01T10:00:00Z",
           "inventory_sha256": "d" * 64, "children": ",".join(CHILDREN)}
RUN = dict(id=45, event="push", head_sha=COMMIT, status="completed", conclusion="success")
JOBS = [dict(name=t, status="completed", conclusion="success") for t in sorted(r.TARGETS)]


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
            with self.assertRaisesRegex(ValueError, "standalone"):
                r.gate(publish)
            matrix.return_value = 22
            r.gate(publish)
            self.assertTrue(Path(tmp, "out").read_text().endswith("crates=true\nrebuild_crates=true\n"))
