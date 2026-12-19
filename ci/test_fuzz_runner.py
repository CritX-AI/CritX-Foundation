import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]

PREFIX = '''
import json, os, pathlib, sys

command = sys.argv[1:]
remaining, duration, *targets = command[4:]
root = pathlib.Path(os.environ['TEST_ROOT'])
batch = root / f'{remaining}-{targets[0]}'
batch.mkdir()
with (root / 'batches.jsonl').open('a') as trace:
    print(json.dumps([int(remaining), int(duration), targets]), file=trace)
os.environ.update(BATCH=str(batch), TARGETS=' '.join(targets))
os.execvp(command[0], command)
'''

FUZZER = '''
import os, pathlib, sys, time

nightly, fuzz, run, target, corpus, separator, length, rss, timeout, duration, artifacts = sys.argv[1:]
assert (nightly, fuzz, run, separator, length, rss, timeout) == (
    '+nightly-2026-11-15', 'fuzz', 'run', '--', '-max_len=65536', '-rss_limit_mb=1536', '-timeout=15')
corpus = pathlib.Path(corpus)
batch = pathlib.Path(os.environ['BATCH'])
(batch / target).touch()
deadline = time.monotonic() + 5
while not all((batch / peer).exists() for peer in os.environ['TARGETS'].split()):
    assert time.monotonic() < deadline, 'batch did not start together'
    time.sleep(0.01)
print(f'output:{target}')
seconds = int(duration.removeprefix('-max_total_time='))
if seconds == 10:
    assert (corpus / 'new-1200').exists(), 'lost evolved corpus'
(corpus / f'new-{seconds}').write_text(target)
if target == 'inventory':
    archive = pathlib.Path(artifacts.removeprefix('-artifact_prefix='))
    (archive / 'crash-example').write_text('retained input')
    sys.exit(23)
if target == 'packet' and seconds == 10:
    seconds -= 1
print(f'Done 100 runs in {seconds} second(s)')
'''


class FuzzSchedule(unittest.TestCase):
    def run_campaign(self, root, target, seconds, *args):
        for name, script in [('prefix', PREFIX), ('cargo', FUZZER)]:
            command = root / name
            command.write_text('#!/usr/bin/env python3\n' + script)
            command.chmod(0o700)
        out = root / 'results with spaces'
        env = dict(os.environ, TEST_ROOT=str(root), PATH=f"{root}:{os.environ['PATH']}")
        result = subprocess.run(
            ['bash', 'fuzz/run.sh', target, str(seconds), str(out), *args, str(root / 'prefix')],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=30,
        )
        batches = [json.loads(line) for line in (root / 'batches.jsonl').read_text().splitlines()]
        return result, batches, out

    def test_batches_continue_after_failed_or_short_session(self):
        with TemporaryDirectory() as tmp:
            result, batches, out = self.run_campaign(Path(tmp), 'all', 1210, '--jobs', '3', '--')
            self.assertEqual(result.returncode, 23, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("inventory incomplete after 0 of 1210", result.stderr)
            self.assertIn("packet incomplete after 1200 of 1210", result.stderr)
            self.assertNotIn(str(out), result.stderr)
            self.assertEqual(batches, [
                [1210, 1200, ['json', 'inventory', 'packet']], [10, 10, ['json', 'packet']],
                [1210, 1200, ['lifecycle', 'codec']], [10, 10, ['lifecycle', 'codec']],
            ])
            for target, completed, exit_status in [('json', 1210, 0), ('inventory', 0, 23),
                                                   ('packet', 1200, 1), ('lifecycle', 1210, 0),
                                                   ('codec', 1210, 0)]:
                with self.subTest(target=target):
                    dest = out / target
                    self.assertEqual(json.loads((dest / 'result.json').read_text()), dict(
                        target=target, jobs=3, requested_seconds=1210, completed_seconds=completed,
                        status='incomplete' if exit_status else 'complete', exit_status=exit_status,
                    ))
                    logs = sorted(dest.glob('*.log'))
                    self.assertEqual([log.name for log in logs],
                                     ['1210.log'] if target == 'inventory' else ['10.log', '1210.log'])
                    for log in logs:
                        self.assertEqual(
                            [line for line in log.read_text().splitlines() if line.startswith('output:')],
                            [f'output:{target}'],
                        )
                    self.assertNotIn('new-', (dest / 'initial.sha256').read_text())
                    self.assertIn('new-1200', (dest / 'final.sha256').read_text())
            self.assertTrue((out / 'inventory' / 'artifacts' / 'crash-example').is_file())

    def test_refused_options_never_echo_control_text(self):
        for target, seconds in [("bad\n\x1b[2Jprivate", "60"), ("json", "1\nprivate")]:
            result = subprocess.run(["bash", "fuzz/run.sh", target, seconds, "unused"],
                                    cwd=ROOT, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(len(result.stderr.splitlines()), 1)
            self.assertNotIn("private", result.stderr)

    def test_default_records_one_job(self):
        with TemporaryDirectory() as tmp:
            result, batches, out = self.run_campaign(Path(tmp), 'json', 60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("json: completed 60 requested seconds", result.stderr)
            self.assertEqual(batches, [[60, 60, ['json']]])
            self.assertEqual(json.loads((out / 'json' / 'result.json').read_text()), dict(
                target='json', jobs=1, requested_seconds=60, completed_seconds=60,
                status='complete', exit_status=0,
            ))


if __name__ == '__main__':
    unittest.main()
