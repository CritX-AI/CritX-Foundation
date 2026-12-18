"""Run the Kani selections in jobs.tsv and save the native output for each one."""
import argparse
import csv
from pathlib import Path
import re
import shlex
import subprocess
import sys

PROOFS = Path(__file__).resolve().parent


class RunnerParser(argparse.ArgumentParser):
    def print_help(self, file=None) -> None:
        stream = file or sys.stdout
        stream.write(self.format_help())
        stream.flush()

    def error(self, message: str) -> None:
        super().error("supply an output directory and valid selection options; see --help")


def selection(path: Path, stem: str | None) -> list[dict[str, str]]:
    jobs = []
    with path.open(encoding="utf-8", newline="") as stream:
        table = csv.DictReader(stream, delimiter="\t", strict=True)
        for job in table:
            if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,127}", job.get("stem") or ""):
                raise ValueError(f"jobs table line {table.line_num}: check the selection stem")
            if stem is not None and job["stem"] != stem:
                continue
            if (not all(job.get(key) for key in ("workspace", "filter"))
                    or not all(re.fullmatch(r"[1-9][0-9]*", job.get(key) or "")
                               for key in ("jobs", "wall_limit", "timeout", "memory_mib"))
                    or any(job.get(key) is None for key in ("flags", "cbmc_args"))):
                raise ValueError(f"jobs table line {table.line_num}: check the selection columns and positive limits")
            jobs.append(job)
    return jobs


def main() -> int:
    parser = RunnerParser(prog="run-kani.py", description=__doc__)
    parser.add_argument("output", type=Path, help="run directory; outputs go in log/")
    parser.add_argument("--stem", help="select one row instead of the whole table")
    parser.add_argument("--jobs", type=Path, default=PROOFS / "results/jobs.tsv",
                        help="trusted jobs table selecting workspaces and Kani arguments")
    parser.add_argument("--cargo-config", help="Cargo config, relative to each selected workspace or absolute")
    args = parser.parse_args()
    jobs = selection(args.jobs, args.stem)
    if not jobs:
        parser.exit(2, "run-kani: error: no matching selection; choose a stem from the jobs table\n")
    log = args.output.resolve() / "log"
    log.mkdir(parents=True, exist_ok=True)
    cargo = ["cargo", "--config", args.cargo_config] if args.cargo_config else ["cargo"]
    status = 0
    failures = 0
    for job in jobs:
        stem = job["stem"]
        export = log / (stem + ".json")
        log_file = log / (stem + ".log")
        if export.exists() or log_file.exists():
            parser.exit(2, f"run-kani: error: output already exists for {stem}; inspect it and use a new run directory\n")
        cmd = ["timeout", "-k", "5s", job["wall_limit"] + "s", *cargo, "kani", "--output-format=terse",
               "-j", job["jobs"], "--harness", job["filter"], *shlex.split(job["flags"]),
               "-Z", "unstable-options", "--harness-timeout", job["timeout"] + "s",
               "--export-json", str(export), *shlex.split(job["cbmc_args"])]
        try:
            with log_file.open("xb") as output:
                rc = subprocess.run(cmd, cwd=PROOFS / job["workspace"], stdout=output, stderr=subprocess.STDOUT).returncode
        except OSError as error:
            raise ValueError(f"{stem}: cannot open log or launch selection ({error.strerror}); "
                             "check log/, the workspace and timeout") from error
        if rc:
            failures += 1
            if failures <= 20:
                print(f"run-kani: error: {stem} exited with status {rc}; inspect log/{stem}.log",
                      file=sys.stderr, flush=True)
            status = rc
    if failures > 20:
        print(f"run-kani: error: {failures} selections failed; inspect log/ for the remaining failures",
              file=sys.stderr)
    return status


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (csv.Error, UnicodeError):
        sys.exit("run-kani: error: cannot decode jobs table; supply UTF-8 tab-separated rows")
    except OSError as exc:
        sys.stdout = None
        sys.exit(f"run-kani: error: {exc.strerror}; check the jobs table, run directory and output streams")
    except ValueError as exc:
        sys.exit(f"run-kani: error: {exc}; inspect the selection and any partial logs")
