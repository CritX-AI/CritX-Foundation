"""Rehearse Foundation and publish the two sealed crate archives in dependency order."""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
import hashlib
import http.client
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from urllib.parse import urlsplit
import zlib

if __package__:
    from . import check_packages
else:
    import check_packages

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "CritX-AI/critx-foundation"
WORKFLOW = ".github/workflows/release.yml"
CRATES = ("critx-wire", "critx-protocol")
TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"}
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?"
SHA = r"[0-9a-f]{40}"
DIGEST = r"[0-9a-f]{64}"
ID = r"[1-9][0-9]{0,19}"
FORMAT = "regen.release-inventory/1"
INVENTORY = "inventory.json"
SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
MAX_INVENTORY = 1024 * 1024
MAX_RESPONSE = 8 * 1024 * 1024
API = "https://crates.io/api/v1/crates"
INDEX = "https://index.crates.io"
STATIC = "https://static.crates.io/crates"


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


def redact(text):
    keys = ("GH_TOKEN", "GITHUB_TOKEN", "CRATES_IO_TOKEN", "CARGO_REGISTRY_TOKEN")
    for secret in sorted(filter(None, map(os.getenv, keys)), key=len, reverse=True):
        text = text.replace(secret, "***")
    return text


def emit(text, stream=None):
    print(redact(text), file=stream, flush=True)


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


def check_run_context(dispatch, env, *, check_expiry=True):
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
    if check_expiry:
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


def check_checkout(dispatch):
    require(git("rev-parse", "HEAD").decode().strip() == dispatch.commit, "Check out the dispatched commit")
    require(sha256(git("cat-file", "blob", f"{dispatch.commit}:{WORKFLOW}")) == dispatch.workflow_sha256,
            "Check the release workflow SHA-256 at the dispatched commit")
    require(workspace_version() == dispatch.version, "Match the workspace package version")


def gate(dispatch):
    check_checkout(dispatch)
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


def bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f"Check {path.name} against the {limit}-byte limit")
    return data


def archive_files(data, name, version):
    """Use the standalone package limits and never unpack transfer data on disk."""
    require(len(data) <= check_packages.MAX_ARCHIVE, "Crate exceeds 512 KiB")
    prefix = f"{name}-{version}/"
    files = {}
    seen = set()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            raw = stream.read(check_packages.MAX_TAR + 1)
        require(len(raw) <= check_packages.MAX_TAR, "Crate expands beyond 8 MiB")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            for member in archive:
                path = member.name.removeprefix(prefix)
                require(len(files) < 2048 and member.name.startswith(prefix) and len(path) <= 512
                        and not {"", ".", "..", "proofs", "fuzz"}.intersection(path.split("/"))
                        and "\\" not in path and path.casefold() not in seen
                        and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and member.sparse is None
                        and 0 <= member.size <= check_packages.MAX_TAR, f"Check {name} archive paths, types and bounds")
                seen.add(path.casefold())
                content = archive.extractfile(member).read()
                require(len(content) == member.size, f"Truncated tar member in {name}")
                files[path] = content
            require(not raw[archive.offset:].strip(b"\0"), f"Unexpected trailing data in {name}")
    except (OSError, EOFError, zlib.error, tarfile.TarError, OverflowError, RecursionError):
        raise ValueError(f"Check the gzip and tar data for {name}") from None
    require(check_packages.REQUIRED | {".cargo_vcs_info.json"} <= files.keys(), f"Missing required files in {name}")
    return files


def metadata(files, name, version):
    """Derive both the upload and local index from Cargo's normalized Foundation manifest."""
    manifest = tomllib.loads(files["Cargo.toml"].decode())
    package = manifest["package"]
    require((package["name"], package["version"]) == (name, version), "Check the packaged name and version")
    require("target" not in manifest and "build-dependencies" not in manifest,
            "Check for unsupported target or build dependencies")
    deps = []
    for section, kind in (("dependencies", "normal"), ("dev-dependencies", "dev")):
        dependencies = manifest.get(section, {})
        require(isinstance(dependencies, dict), f"Check the {section} table for {name}")
        for dep, spec in dependencies.items():
            require(isinstance(spec, dict) and spec.keys() <= {"version", "features", "optional", "default-features"},
                    f"Use only crates.io versions in {name}")
            req = spec["version"]
            require(re.fullmatch(f"[=^]?{VERSION}", req), f"Check dependency version requirements in {name}")
            deps.append(dict(name=dep, version_req="^" + req if req[0].isdigit() else req,
                             features=spec.get("features", []), optional=spec.get("optional", False),
                             default_features=spec.get("default-features", True), target=None, kind=kind,
                             registry=None, explicit_name_in_toml=None))
    local = [(d["name"], d["version_req"], d["kind"]) for d in deps if d["name"] in CRATES]
    require(local == ([] if name == "critx-wire" else [("critx-wire", "=" + version, "normal")]),
            "Check the exact critx-wire dependency and release order")
    require(package["readme"] == "README.md", f"Check {name} readme")
    return dict(name=name, vers=version, deps=deps, features=manifest.get("features", {}),
                authors=package.get("authors", []), description=package["description"],
                documentation=package.get("documentation"), homepage=package.get("homepage"),
                readme=files["README.md"].decode(), readme_file="README.md", keywords=package.get("keywords", []),
                categories=package.get("categories", []), license=package["license"], license_file=None,
                repository=package["repository"], badges={}, links=None, rust_version=package["rust-version"])


def upstream():
    locked = {}
    for p in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]:
        if p["name"] in CRATES and "source" not in p:
            continue
        require(p["source"] == SOURCE and p["name"] not in CRATES, "Fetch only locked crates.io dependencies")
        locked[p["name"], p["version"]] = p["checksum"]
    return locked


def check_crate(data, name, version, commit, locked):
    files = archive_files(data, name, version)
    vcs = read_json(files[".cargo_vcs_info.json"])
    require(vcs["git"]["sha1"] == commit and vcs["git"].get("dirty", False) is False and vcs["path_in_vcs"] == f"crates/{name}",
            f"Package {name} from the clean checked commit")
    seen = set()
    for package in tomllib.loads(files["Cargo.lock"].decode())["package"]:
        key = package["name"], package["version"]
        require(key not in seen, f"Duplicate package in {name} lock")
        seen.add(key)
        if key == (name, version):
            require("source" not in package and "checksum" not in package, f"Check {name} lock root")
        else:
            require(package.get("source") == SOURCE and key in locked and package.get("checksum") == locked[key],
                    f"Unsealed dependency in {name} lock")
    require((name, version) in seen and ("critx-wire", version) in seen, f"Missing Foundation package in {name} lock")
    return metadata(files, name, version)


def child(name, version, checksum):
    return dict(kind="crate", id=child_id(name, version), name=name, version=version,
                file=crate_key(name, version), cksum=checksum)


def load_inventory(raw, dispatch=None):
    require(len(raw) <= MAX_INVENTORY, "Inventory exceeds 1 MiB")
    if dispatch:
        require(sha256(raw) == dispatch.inventory_sha256, "Check the dispatched inventory digest")
    inv = read_json(raw)
    require(isinstance(inv, dict) and inv.keys() == {"format", "repository", "version", "commit", "files", "children"}
            and inv["format"] == FORMAT and isinstance(inv["repository"], str)
            and inv["repository"].lower() == REPOSITORY.lower(), "Check Foundation inventory format and repository")
    version = inv["version"]
    require(isinstance(version, str) and len(version) <= 128 and re.fullmatch(VERSION, version)
            and isinstance(inv["commit"], str) and re.fullmatch(SHA, inv["commit"]), "Check inventory version and commit")
    require(isinstance(inv["files"], list) and len(inv["files"]) == len(CRATES), "Seal both Foundation crates")
    expected = {crate_key(n, version) for n in CRATES}
    files = {}
    for entry in inv["files"]:
        require(isinstance(entry, dict) and {"key", "length", "sha256"} <= entry.keys()
                <= {"key", "length", "sha256", "reproducible"} and isinstance(entry["key"], str)
                and entry["key"] in expected and entry["key"] not in files
                and type(entry["length"]) is int and 0 < entry["length"] <= check_packages.MAX_ARCHIVE
                and isinstance(entry["sha256"], str) and re.fullmatch(DIGEST, entry["sha256"])
                and type(entry.get("reproducible", False)) is bool, "Check inventory file keys, lengths and digests")
        files[entry["key"]] = entry
    require(inv["children"] == [child(n, version, files[crate_key(n, version)]["sha256"]) for n in CRATES],
            "Bind both crate children to the sealed files in dependency order")
    if dispatch:
        require((version, inv["commit"]) == (dispatch.version, dispatch.commit), "Check inventory version and commit")
        require(all(not f.get("reproducible") or f["key"] in dispatch.rebuild for f in files.values()),
                "Include every required rebuild key")
    return inv


def verify_archives(inv, archives):
    locked = upstream()
    metas = {}
    for item in inv["children"]:
        name, key = item["name"], item["file"]
        entry = next(f for f in inv["files"] if f["key"] == key)
        data = archives[key]
        require(len(data) == entry["length"] and sha256(data) == entry["sha256"], f"Check sealed bytes for {key}")
        metas[key] = check_crate(data, name, inv["version"], inv["commit"], locked)
        locked[name, inv["version"]] = entry["sha256"]
    return metas


def read_archives(directory, version):
    keys = {crate_key(n, version) for n in CRATES}
    require({p.name for p in directory.iterdir()} - {INVENTORY} == keys, "Keep just the two crate files and inventory")
    return {key: bounded(directory / key, check_packages.MAX_ARCHIVE) for key in sorted(keys)}


def make_inventory(directory, version, commit, repository, reproducible):
    require(re.fullmatch(VERSION, version) and version == workspace_version(), "Match the workspace package version")
    archives = read_archives(directory, version)
    require(set(reproducible) <= archives.keys(), "Declare only sealed files reproducible")
    entries = [dict(key=k, length=len(v), sha256=sha256(v), **({"reproducible": True} if k in reproducible else {}))
               for k, v in archives.items()]
    children = [child(n, version, sha256(archives[crate_key(n, version)])) for n in CRATES]
    document = dict(format=FORMAT, repository=repository, version=version, commit=commit, files=entries, children=children)
    raw = (json.dumps(document, indent=2) + "\n").encode()
    verify_archives(load_inventory(raw), archives)
    (directory / INVENTORY).write_bytes(raw)
    return sha256(raw)


def load_sealed(directory, dispatch):
    inv = load_inventory(bounded(directory / INVENTORY, MAX_INVENTORY), dispatch)
    archives = read_archives(directory, inv["version"])
    return inv, archives, verify_archives(inv, archives)


def fetch_bundle(dispatch, output):
    release_id, asset_id = dispatch.bundle.split("/")
    release = github(f"releases/{release_id}")
    require(str(release["id"]) == release_id and release["draft"] is True and release["tag_name"] != f"v{dispatch.version}",
            "Use a separate unpublished transfer draft")
    assets = github(f"releases/{release_id}/assets?per_page=100")
    keys = {INVENTORY, *(crate_key(n, dispatch.version) for n in CRATES)}
    require(isinstance(assets, list) and len(assets) == len(keys) and {a["name"] for a in assets} == keys
            and len({a["id"] for a in assets}) == len(keys), "Check the three transfer assets")

    def download(key, limit):
        asset = next(a for a in assets if a["name"] == key)
        require(type(asset["id"]) is int and asset["id"] > 0 and asset["state"] == "uploaded"
                and type(asset["size"]) is int and 0 < asset["size"] <= limit
                and (key != INVENTORY or str(asset["id"]) == asset_id), f"Check transfer asset {key}")
        data = github(f"releases/assets/{asset['id']}", asset_limit=limit)
        require(len(data) == asset["size"] and asset.get("digest") in (None, "sha256:" + sha256(data)),
                f"Check transfer length and digest for {key}")
        return data

    raw = download(INVENTORY, MAX_INVENTORY)
    inv = load_inventory(raw, dispatch)
    archives = {f["key"]: download(f["key"], f["length"]) for f in inv["files"]}
    verify_archives(inv, archives)
    output.mkdir(parents=True)
    for key, data in archives.items():
        (output / key).write_bytes(data)
    (output / INVENTORY).write_bytes(raw)
    emit(f"Verified Foundation inventory {dispatch.inventory_sha256}")


def compare_rebuild(dispatch, sealed, rebuilt):
    _, archives, _ = load_sealed(sealed, dispatch)
    for key in dispatch.rebuild:
        require(bounded(rebuilt / key, check_packages.MAX_ARCHIVE) == archives[key], f"{key} rebuild differs")
        emit(f"{key} matches {sha256(archives[key])}")


def cargo(home, *args):
    prefix = []
    if guard := os.environ.get("GUARD"):
        prefix = [sys.executable, guard, "--memory-mib", "8192", "--seconds", "1800", "--"]
    env = dict(os.environ, CARGO_HOME=str(home))
    env.setdefault("CARGO_TARGET_DIR", str(home.parent / "target"))
    subprocess.run([*prefix, "cargo", *args], cwd=ROOT, env=env, check=True)


def index_path(name):
    prefix = {1: "1", 2: "2", 3: f"3/{name[0]}"}.get(len(name), f"{name[:2]}/{name[2:4]}")
    return f"{prefix}/{name}".lower()


def add_package(overlay, row, data):
    key = crate_key(row["name"], row["vers"])
    require(sha256(data) == row["cksum"], f"Check archive checksum for {key}")
    (overlay / key).write_bytes(data)
    index = overlay / "index" / index_path(row["name"])
    index.parent.mkdir(parents=True, exist_ok=True)
    with index.open("a") as out:
        print(json.dumps(row, separators=(",", ":")), file=out)


def populate(home, overlay, locked):
    """Copy only the locked version's index row and matching archive from the fresh sparse cache."""
    cargo(home, "fetch", "--locked")
    index, = (home / "registry/index").glob("index.crates.io-*")
    overlay.mkdir()
    for (name, version), checksum in locked.items():
        cache = bounded(index / ".cache" / index_path(name), MAX_RESPONSE)
        require(cache[:1] == b"\x03", "Check the pinned Cargo sparse cache format")
        # Five header bytes, then NUL-separated etag and (version, JSON) pairs.
        parts = cache[5:].split(b"\0")
        line, = (row for ver, row in zip(parts[1::2], parts[2::2]) if ver == version.encode())
        row = read_json(line)
        require((row["name"], row["vers"], row["cksum"]) == (name, version, checksum),
                f"Check sparse index against Cargo.lock for {name} {version}")
        archive = home / "registry/cache" / index.name / crate_key(name, version)
        add_package(overlay, row, bounded(archive, MAX_RESPONSE))
    (home / "config.toml").write_text(
        '[source.crates-io]\nreplace-with = "sealed"\n[source.sealed]\n'
        f'local-registry = {json.dumps(str(overlay))}\n[net]\noffline = true\n'
    )


def index_row(meta, checksum):
    deps = [dict(name=d["name"], req=d["version_req"], features=d["features"], optional=d["optional"],
                 default_features=d["default_features"], target=d["target"], kind=d["kind"]) for d in meta["deps"]]
    return dict(name=meta["name"], vers=meta["vers"], deps=deps, cksum=checksum, features=meta["features"],
                yanked=False, links=None, rust_version=meta["rust_version"], v=2)


def consumer(home, version, archives, *, live=False):
    """Use only the independent fixture, its test data and registry dependencies locked to the seal."""
    work = home.parent
    fixture = work / "fixtures/consumer"
    for path in ("fixtures/consumer", "fixtures/golden", *(f"crates/{n}/tests/golden" for n in CRATES)):
        shutil.copytree(ROOT / path, work / path, ignore=shutil.ignore_patterns("target"))
    manifest = fixture / "Cargo.toml"
    lock = fixture / "Cargo.lock"
    text, pins = manifest.read_text(), lock.read_text()
    for name in CRATES:
        text = text.replace(f'path = "../../crates/{name}", ', "")
        dep = tomllib.loads(text)["dev-dependencies"][name]
        require("path" not in dep and dep["version"] == "=" + version, f"Check consumer dependency on {name}")
        package = f'name = "{name}"\nversion = "{version}"\n'
        require(pins.count(package) == 1, f"Check consumer lock for {name}")
        digest = sha256(archives[crate_key(name, version)])
        pins = pins.replace(package, package + f'source = "{SOURCE}"\nchecksum = "{digest}"\n')
    manifest.write_text(text)
    lock.write_text(pins)
    args = ["--locked", "--manifest-path", manifest]
    if live:
        cargo(home, "fetch", *args)
    cargo(home, "test", "--offline", *args)
    cargo(home, "test", "--offline", *args, "--features", "arbitrary_precision")


def seal_crates(version, output, test_consumer=True):
    require(version == workspace_version(), "Match the workspace package version")
    commit = git("rev-parse", "HEAD").decode().strip()
    lock = (ROOT / "Cargo.lock").read_bytes()
    locked = upstream()
    archives = {}
    with tempfile.TemporaryDirectory(prefix="foundation-seal-") as tmp:
        home, overlay = Path(tmp) / "cargo", Path(tmp) / "sealed"
        target = Path(os.environ.get("CARGO_TARGET_DIR", Path(tmp) / "target"))
        populate(home, overlay, locked)
        for name in CRATES:
            cargo(home, "package", "--offline", "--locked", "--no-verify", "--registry", "crates-io", "-p", name)
            key = crate_key(name, version)
            data = bounded(target / "package" / key, check_packages.MAX_ARCHIVE)
            meta = check_crate(data, name, version, commit, locked)
            locked[name, version] = sha256(data)
            add_package(overlay, index_row(meta, locked[name, version]), data)
            archives[key] = data
            emit(f"Sealed {key} ({len(data)} bytes, SHA-256 {locked[name, version]})")
        if test_consumer:
            consumer(home, version, archives)
    require((ROOT / "Cargo.lock").read_bytes() == lock, "Workspace Cargo.lock changed during packaging")
    output.mkdir(parents=True, exist_ok=True)
    require(not any(output.iterdir()), "Use an empty output directory")
    for key, data in archives.items():
        (output / key).write_bytes(data)


def indexed(name, version):
    data = get(f"{INDEX}/{index_path(name)}", optional=True)
    if data is None:
        return None
    rows = data.removesuffix(b"\n").split(b"\n", 4096)
    require(len(rows) <= 4096, f"Check sparse row count for {name}")
    seen = set()
    checksum = None
    for line in rows:
        require(0 < len(line) <= 256 * 1024, f"Check sparse row size for {name}")
        row = read_json(line)
        require(row["name"] == name and isinstance(row["vers"], str) and row["vers"] and row["vers"] not in seen
                and re.fullmatch(DIGEST, row["cksum"]), f"Check sparse index entries for {name}")
        seen.add(row["vers"])
        if row["vers"] == version:
            require(row.get("yanked", False) is False, f"{name} {version} was yanked")
            checksum = row["cksum"]
    return checksum or ""  # A registered crate without this version differs from a missing crate.


def confirm(item, data, checksum):
    name = item["name"]
    require(checksum == item["cksum"], f"Check the sparse index checksum for {name}")
    download = get(f"{STATIC}/{name}/{item['file']}", limit=check_packages.MAX_ARCHIVE)
    require(download == data, f"Registry bytes differ for {name}")


def present(item, data, owner=None):
    """Only concordant absence permits a write. Presence requires an identical download."""
    name, version = item["name"], item["version"]
    checksum = indexed(name, version)
    response = get(f"{API}/{name}", optional=True)
    require((response is None) == (checksum is None), f"Registry and index disagree about {name}")
    if response is None:
        return False
    api = read_json(response)
    require(api["crate"]["id"] == name, f"Check the registered name for {name}")
    if owner:
        users = read_json(get(f"{API}/{name}/owners"))["users"]
        require(owner in {u["login"] for u in users}, f"Check CRATES_IO_OWNER for {name}")
    versions = api["versions"]
    require(isinstance(versions, list) and 0 < len(versions) <= 4096
            and all(isinstance(v["num"], str) and v["num"] for v in versions), f"Check registry versions for {name}")
    matches = [v for v in versions if v["num"] == version]
    require(len(matches) == int(bool(checksum)), f"Registry and index disagree about {name} {version}")
    if not matches:
        return False
    require(matches[0].get("checksum", checksum) == checksum and matches[0].get("yanked", False) is False,
            f"Check registry checksum and status for {name}")
    confirm(item, data, checksum)
    return True


def preflight(dispatch, inv, archives, owner):
    for item in inv["children"]:
        if item["id"] in dispatch.children:
            found = present(item, archives[item["file"]], owner)
            emit(f"{item['id']} " + ("already written with identical bytes" if found else "not written yet"))
        elif item["name"] == "critx-wire":
            require(present(item, archives[item["file"]], owner), "Publish the sealed wire dependency before protocol")


def retry_delay(header):
    if header and len(header) <= 64:
        if re.fullmatch("[0-9]+", header):
            return int(header) + 1
        try:
            return max(1, math.ceil(parsedate_to_datetime(header).timestamp() - time.time()) + 1)
        except (ValueError, TypeError, OverflowError, OSError):
            pass
    return 605


def put(body, token, dispatch, cid, attempt):
    """Send exactly one Cargo registry request. Never follow a redirect with the credential."""
    url = urlsplit(f"{API}/new")
    connection = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    conn = connection(url.hostname, url.port, timeout=30)
    try:
        try:
            conn.connect()
        except OSError:
            raise ValueError("Check registry connectivity. No upload request was sent") from None
        emit(f"SEND {dispatch.correlation} {cid} {attempt}")
        dispatch.check_expiry()
        conn.request("PUT", url.path, body, {"Authorization": token, "Content-Type": "application/octet-stream",
                                            "Accept": "application/json", "User-Agent": "critx-foundation-release/1"})
        response = conn.getresponse()
        reply = response.read(65537)
        require(len(reply) <= 65536, "Registry reply exceeds 64 KiB. Settle the destination")
        return response.status, response.getheader("Retry-After"), reply
    finally:
        conn.close()


class Refused(ValueError):
    """The registry refused the request or another attempt would exceed the wait budget."""


def upload(dispatch, item, data, meta, owner, token):
    encoded = json.dumps(meta, separators=(",", ":")).encode()
    body = struct.pack("<I", len(encoded)) + encoded + struct.pack("<I", len(data)) + data
    for attempt in range(1, 7):
        check_tag(dispatch)
        try:
            status, retry, reply = put(body, token, dispatch, item["id"], attempt)
        except (OSError, http.client.HTTPException):
            # A lost reply is ambiguous. Observe the destination and never repeat the PUT blindly.
            status = None
        if status is None or status >= 500:
            break
        if status != 429:
            result = read_json(reply) if status == 200 else None
            if not isinstance(result, dict) or "errors" in result or result.get("ok", True) is not True:
                raise Refused(f"Registry refused upload (HTTP {status}). Settle the destination")
            break
        delay = retry_delay(retry)
        if attempt == 6 or delay > 900:
            raise Refused("Registry rate limit exceeds five waits or 900 seconds per wait")
        dispatch.check_expiry(delay)
        emit(f"HTTP 429. Checking the destination again in {delay} seconds.")
        time.sleep(delay)
        if present(item, data, owner):
            return
    for poll in range(60):
        if poll:
            time.sleep(5)
        checksum = indexed(item["name"], item["version"])
        if checksum:
            confirm(item, data, checksum)
            return
    raise ValueError(f"Upload unconfirmed for {item['id']}. Read the destination with settle")


def publish_crates(dispatch, inv, archives, metas, owner):
    token = os.environ.get("CRATES_IO_TOKEN") or os.environ.get("CARGO_REGISTRY_TOKEN", "")
    require(re.fullmatch(r"[a-zA-Z0-9_.~+/=-]{16,512}", token), "Check the crates.io token")
    run = os.environ["GITHUB_RUN_ID"]
    correlation = dispatch.correlation
    emit(f"BEGIN {correlation} crates run={run} attempt=1 inventory={dispatch.inventory_sha256} "
         f"children={','.join(dispatch.children)}")
    status = "stopped"
    try:
        for item in inv["children"]:
            cid, key = item["id"], item["file"]
            if cid not in dispatch.children:
                continue
            emit(f"START {correlation} {cid}")
            try:
                outcome = "already-present-identical"
                if not present(item, archives[key], owner):
                    upload(dispatch, item, archives[key], metas[key], owner, token)
                    outcome = "applied"
            except Exception as error:
                emit(f"END {correlation} {cid} " + ("refused" if isinstance(error, Refused) else "failed"))
                raise
            emit(f"END {correlation} {cid} {outcome}")
        status = "completed"
    finally:
        emit(f"FINISH {correlation} crates {status} run={run}")


def settle(path, children=""):
    inv = load_inventory(bounded(path, MAX_INVENTORY))
    wanted = set(re.split(r"[\s,]+", children.strip())) if children else {c["id"] for c in inv["children"]}
    require(wanted <= {c["id"] for c in inv["children"]}, "Select crate children from this inventory")
    emit("child\tverdict\treason")
    for item in inv["children"]:
        if item["id"] not in wanted:
            continue
        try:
            data = bounded(path.parent / item["file"], check_packages.MAX_ARCHIVE)
            entry = next(f for f in inv["files"] if f["key"] == item["file"])
            require(len(data) == entry["length"] and sha256(data) == item["cksum"], "Check local sealed bytes")
            if present(item, data):
                verdict, reason = "applied", "the destination holds the sealed bytes"
            else:
                verdict, reason = "open", "the destination does not hold it"
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            verdict, reason = "held", " ".join(redact(str(error)).split())[:400]
        emit(f"{item['id']}\t{verdict}\t{reason}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("gate")
    commands.add_parser("fetch-bundle").add_argument("output", type=Path)
    compare = commands.add_parser("compare-rebuild")
    compare.add_argument("sealed", type=Path)
    compare.add_argument("rebuilt", type=Path)
    compare.add_argument("producer", choices=["crates"], nargs="?", default="crates")
    seal = commands.add_parser("seal-crates")
    seal.add_argument("version")
    seal.add_argument("output", type=Path)
    seal.add_argument("--no-install", action="store_true", help="Skip consumer tests on a comparison build")
    inventory = commands.add_parser("inventory")
    inventory.add_argument("directory", type=Path)
    inventory.add_argument("--version", required=True)
    inventory.add_argument("--commit", required=True)
    inventory.add_argument("--repository", default=REPOSITORY)
    inventory.add_argument("--reproducible", action="append", default=[], metavar="KEY")
    for action in ("preflight", "publish-crates", "test-consumer"):
        commands.add_parser(action).add_argument("sealed", type=Path)
    settle_cmd = commands.add_parser("settle")
    settle_cmd.add_argument("inventory", type=Path)
    settle_cmd.add_argument("--children", default="")
    args = parser.parse_args()
    if args.action == "settle":
        return settle(args.inventory, args.children)
    if args.action == "seal-crates":
        return seal_crates(args.version, args.output, not args.no_install)
    if args.action == "inventory":
        return emit(make_inventory(args.directory, args.version, args.commit, args.repository, args.reproducible))
    dispatch = parse_dispatch(read_json(os.environ["DISPATCH_INPUTS"].encode()))
    # Index confirmation can finish after the deadline for starting writes.
    check_run_context(dispatch, os.environ, check_expiry=args.action != "test-consumer")
    if args.action == "gate":
        return gate(dispatch)
    require(dispatch.mode == "publish", "Only publication uses a transfer bundle")
    if args.action == "fetch-bundle":
        return fetch_bundle(dispatch, args.output)
    if args.action == "compare-rebuild":
        return compare_rebuild(dispatch, args.sealed, args.rebuilt)
    inv, archives, metas = load_sealed(args.sealed, dispatch)
    if args.action == "test-consumer":
        protocol = child_id("critx-protocol", dispatch.version)
        if protocol not in dispatch.children and not indexed("critx-protocol", dispatch.version):
            return emit(f"Skipping live consumer test until {protocol} is published.")
        with tempfile.TemporaryDirectory(prefix="foundation-live-") as tmp:
            return consumer(Path(tmp) / "cargo", dispatch.version, archives, live=True)
    owner = os.environ.get("CRATES_IO_OWNER", "").strip()
    require(owner, "Set CRATES_IO_OWNER in the release environment")
    if args.action == "preflight":
        return preflight(dispatch, inv, archives, owner)
    if args.action == "publish-crates":
        check_checkout(dispatch)
        publish_crates(dispatch, inv, archives, metas, owner)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, RecursionError, subprocess.SubprocessError) as error:
        emit(f"Release stopped. {redact(str(error))[:400]!r}", sys.stderr)
        sys.exit(1)
