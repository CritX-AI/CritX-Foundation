"""Rehearse Foundation and publish the two sealed crate archives in dependency order."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "CritX-AI/critx-foundation"
WORKFLOW = ".github/workflows/release.yml"
CRATES = ("critx-wire", "critx-protocol")
TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"}
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?"
SHA = r"[0-9a-f]{40}"
DIGEST = r"[0-9a-f]{64}"
ID = r"[1-9][0-9]{0,19}"
MAX_RESPONSE = 8 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_json(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate JSON field")
        return result

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=lambda _: require(False, "Invalid JSON number"))
    except (ValueError, RecursionError):
        raise ValueError("Check JSON encoding, syntax and duplicate fields") from None


def emit(text, stream=None):
    for key in ("GH_TOKEN", "GITHUB_TOKEN", "CRATES_IO_TOKEN", "CARGO_REGISTRY_TOKEN"):
        secret = os.environ.get(key)
        if secret:
            text = text.replace(secret, "***")
    print(text, file=stream, flush=True)


def get(url, *, limit=MAX_RESPONSE, headers=(), asset=False, optional=False):
    """Bound even chunked responses. Pass credentials on stdin and follow only asset redirects."""
    args = ["curl", "-q", "--silent", "--max-time", "25", "--max-filesize", str(limit),
            "--user-agent", "critx-foundation-release/1", "--header", "@-", "--write-out", "%{http_code}"]
    if asset:
        args += ["--location", "--max-redirs", "3", "--proto-redir", "=https"]
    result = subprocess.run([*args, url], input="\n".join(headers).encode(), capture_output=True, timeout=30)
    require(result.returncode == 0, f"Check connectivity and the {limit}-byte response limit at {url}")
    body, status = result.stdout[:-3], result.stdout[-3:]
    if optional and status == b"404":
        return None
    require(status == b"200" and len(body) <= limit, f"Check {url} (HTTP {status.decode()})")
    return body


def github(path, *, asset_limit=None):
    accept = "application/octet-stream" if asset_limit else "application/vnd.github+json"
    data = get(f"https://api.github.com/repos/{REPOSITORY}/{path}",
               headers=[f"Authorization: Bearer {os.environ['GH_TOKEN']}", f"Accept: {accept}"],
               asset=bool(asset_limit), limit=asset_limit or MAX_RESPONSE)
    return data if asset_limit else read_json(data)


def child_id(name, version):
    return f"crate:{name}@{version}"


def crate_key(name, version):
    return f"{name}-{version}.crate"


@dataclass(frozen=True)
class Dispatch:
    mode: str
    version: str
    commit: str
    workflow_sha256: str
    correlation: str
    inventory_sha256: str = ""
    bundle: str = ""
    expires: datetime | None = None
    children: tuple = ()
    rebuild: tuple = ()

    def check_expiry(self, delay=0):
        if self.expires:
            require((self.expires - datetime.now(timezone.utc)).total_seconds() > delay,
                    "Dispatch expiry reached or too close for this request. Settle the destinations")


def parse_dispatch(inputs):
    common = {"mode", "version", "commit", "workflow_sha256", "correlation"}
    publish = {"inventory_sha256", "bundle", "expires", "draft", "children", "rebuild"}
    require(isinstance(inputs, dict) and common <= inputs.keys() <= common | publish,
            "Check required and unknown dispatch fields")
    # GitHub sometimes supplies null for an unset optional string.
    values = {key: "" if key in publish and value is None else value for key, value in inputs.items()}
    require(all(isinstance(v, str) and len(v) <= 1024 for v in values.values()), "Expected short string inputs")
    version = values["version"]
    for key, pattern in (("mode", "publish|rehearse"), ("version", VERSION), ("commit", SHA),
                         ("workflow_sha256", DIGEST), ("correlation", f"{DIGEST}-{ID}")):
        require(re.fullmatch(pattern, values[key]), f"Check dispatch field {key}")
    fields = {k: values[k] for k in common}
    if values["mode"] == "rehearse":
        require(not any(values.get(k) for k in publish), "Remove publish inputs from rehearsal")
        return Dispatch(**fields)
    for key, pattern in (("inventory_sha256", DIGEST), ("bundle", f"{ID}/{ID}"),
                         ("expires", r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")):
        require(re.fullmatch(pattern, values.get(key, "")), f"Check publish field {key}")
    draft = values.get("draft")
    require(not draft or (re.fullmatch(ID, draft) and draft != values["bundle"].split("/")[0]),
            "Use a separate positive draft id or leave draft empty")
    children = tuple(values.get("children", "").split(","))
    allowed = tuple(child_id(n, version) for n in CRATES)
    require(children == tuple(c for c in allowed if c in children), "List selected crate children once in upload order")
    rebuild = tuple(values["rebuild"].split(",")) if values.get("rebuild") else ()
    require(len(rebuild) == len(set(rebuild)) and set(rebuild) <= {crate_key(n, version) for n in CRATES},
            "List only distinct Foundation crate keys to rebuild")
    return Dispatch(**fields, children=children, rebuild=rebuild, inventory_sha256=values["inventory_sha256"],
                    bundle=values["bundle"], expires=datetime.fromisoformat(values["expires"]))


def check_run_context(dispatch, env):
    ref = env.get("GITHUB_REF", "")
    repo = env.get("GITHUB_REPOSITORY", "")
    require(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "Use workflow_dispatch")
    require(repo.lower() == REPOSITORY.lower() and env.get("GITHUB_WORKFLOW_REF") == f"{repo}/{WORKFLOW}@{ref}",
            "Dispatch the Foundation release workflow at the selected ref")
    require(re.fullmatch(ID, env.get("GITHUB_RUN_ID", "")), "Check GITHUB_RUN_ID")
    require(env.get("GITHUB_SHA") == env.get("GITHUB_WORKFLOW_SHA") == dispatch.commit,
            "Dispatch at the checked commit and workflow SHA")
    if dispatch.mode == "rehearse":
        require(ref == "refs/heads/main" or re.fullmatch("refs/heads/ci/all/.+", ref),
                "Rehearse on main or a ci/all/ branch")
    else:
        require(ref == f"refs/tags/v{dispatch.version}", "Publish at the matching version tag")
        require(env.get("GITHUB_RUN_ATTEMPT") == "1", "Settle an interrupted publication before a new dispatch")
    dispatch.check_expiry()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def check_tag(dispatch):
    dispatch.check_expiry()
    target = github(f"git/ref/tags/v{dispatch.version}")["object"]
    for _ in range(5):
        if target["type"] == "commit":
            require(target["sha"] == dispatch.commit, "Remote tag differs from the checked commit")
            dispatch.check_expiry()
            return
        require(target["type"] == "tag" and re.fullmatch(SHA, target["sha"]), "Check the remote tag object")
        target = github(f"git/tags/{target['sha']}")["object"]
    raise ValueError("Remote tag did not resolve to a commit within five objects")


def full_matrix(commit):
    """Require the three native jobs together in one successful standalone run."""
    endpoint = f"actions/workflows/ci.yml/runs?head_sha={commit}&status=completed&per_page=100"
    for page in range(1, 11):
        runs = github(f"{endpoint}&page={page}")["workflow_runs"]
        require(isinstance(runs, list) and len(runs) <= 100, "Check the ci.yml runs response")
        for run in runs:
            if (run["head_sha"] != commit or run["status"] != "completed" or run["conclusion"] != "success"
                    or not isinstance(run["event"], str) or not run["event"] or run["event"] == "pull_request"):
                continue
            run_id = run["id"]
            require(type(run_id) is int and run_id > 0, "Check CI run id")
            jobs = github(f"actions/runs/{run_id}/jobs?filter=latest&per_page=100")["jobs"]
            require(isinstance(jobs, list) and len(jobs) <= 100, "Check the CI jobs response")
            native = [j for j in jobs if j["name"] in TARGETS]
            if ({j["name"] for j in native} == TARGETS and
                    all(j["status"] == "completed" and j["conclusion"] == "success" for j in native)):
                return run_id
        if len(runs) < 100:
            break
    return None


def workspace_version():
    return tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]


def gate(dispatch):
    require(git("rev-parse", "HEAD").decode().strip() == dispatch.commit, "Check out the dispatched commit")
    require(sha256(git("cat-file", "blob", f"{dispatch.commit}:{WORKFLOW}")) == dispatch.workflow_sha256,
            "Check the release workflow SHA-256 at the dispatched commit")
    require(workspace_version() == dispatch.version, "Match the workspace package version")
    if dispatch.mode == "publish":
        check_tag(dispatch)
    try:
        run = full_matrix(dispatch.commit)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        if dispatch.mode == "publish":
            raise
        emit("ci.yml status unavailable. Rehearsal can run alongside CI.")
    else:
        if run:
            emit(f"ci.yml run {run} passed on all three platforms.")
        else:
            require(dispatch.mode == "rehearse", "Wait for one successful standalone ci.yml run on all three platforms")
            emit("No passing standalone ci.yml matrix observed yet. Rehearsal can run alongside CI.")
    dispatch.check_expiry()
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print(f"crates={str(bool(dispatch.children)).lower()}", file=out)
        print(f"rebuild_crates={str(bool(dispatch.rebuild)).lower()}", file=out)
