"""Offline tests: no network, no external tools needed except Graphviz (optional).

Run from the repository root:  python3 -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOMAIN = "vulnweb.com"
ENV = {**os.environ, "PYTHONPATH": str(ROOT), "NO_COLOR": "1"}


def heimdallr(*args, check=True):
    return subprocess.run([sys.executable, "-m", "heimdallr", *args], capture_output=True, text=True, env=ENV, cwd=ROOT, check=check)


def run(fixtures, runs, *extra):
    heimdallr(DOMAIN, "--fixtures", str(ROOT / "tests" / fixtures), "-o", str(runs), *extra)
    return json.loads((Path(runs) / DOMAIN / "latest" / "changes.json").read_text())


class PipelineTest(unittest.TestCase):
    def test_baseline_then_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = run("fx1", tmp)
            self.assertFalse(first["has_changes"], "the first run is a baseline, nothing to compare")
            self.assertEqual(sum(first["counts"].values()), 10, "vulnweb.com uses its bundled manual findings (F05, F07, F10)")
            second = run("fx2", tmp)
            self.assertTrue(second["has_changes"])
            text = "\n".join(c["text"] for c in second["changes"])
            for expected in ("New host: admin.vulnweb.com", "protective headers added", "HTTPS now available",
                             "server banner changed", "detected technologies changed"):
                self.assertIn(expected, text)

    def test_identical_runs_are_quiet(self):
        with tempfile.TemporaryDirectory() as tmp:
            run("fx1", tmp)
            self.assertFalse(run("fx1", tmp)["has_changes"], "same data twice must not raise an alert")


class ScanModeTest(unittest.TestCase):
    def test_passive_then_full_is_not_a_flood_of_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            run("fx1", tmp, "--passive")
            full = run("fx1", tmp)
            self.assertTrue(full["mode_changed"])
            self.assertFalse(full["has_changes"], "switching scan mode must not report every host as changed")
            self.assertEqual(full["changes"], [])
            again = run("fx1", tmp)  # now both runs are full: normal comparison
            self.assertFalse(again["mode_changed"])
            self.assertFalse(again["has_changes"])

    def test_full_then_passive_also_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            run("fx1", tmp)
            self.assertTrue(run("fx1", tmp, "--passive")["mode_changed"])

    def test_old_snapshot_without_mode_is_understood(self):
        with tempfile.TemporaryDirectory() as tmp:
            run("fx1", tmp, "--passive")
            snap = Path(tmp) / DOMAIN / "latest" / "snapshot.json"
            data = json.loads(snap.read_text())
            data.pop("active")  # snapshots made before version 1.0.1 have no such key
            snap.write_text(json.dumps(data))
            self.assertTrue(run("fx1", tmp)["mode_changed"])


class CliTest(unittest.TestCase):
    def test_version_and_help(self):
        self.assertIn("heimdallr 1.", heimdallr("--version").stdout)
        self.assertIn("--fail-on-change", heimdallr("--help").stdout)

    def test_bad_domain_is_refused(self):
        r = heimdallr("not a domain", check=False)
        self.assertEqual(r.returncode, 2)
        self.assertIn("not a valid domain", r.stderr)

    def test_url_is_accepted_as_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            heimdallr("HTTPS://VulnWeb.com/some/path", "--fixtures", str(ROOT / "tests/fx1"), "-o", tmp)
            self.assertTrue((Path(tmp) / DOMAIN / "latest").exists())

    def test_json_mode_is_pure_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = heimdallr(DOMAIN, "--fixtures", str(ROOT / "tests/fx1"), "-o", tmp, "--json")
            self.assertEqual(json.loads(r.stdout)["domain"], DOMAIN)

    def test_fail_on_change_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            fx1, fx2 = str(ROOT / "tests/fx1"), str(ROOT / "tests/fx2")
            self.assertEqual(heimdallr(DOMAIN, "--fixtures", fx1, "-o", tmp, "--fail-on-change", check=False).returncode, 0)
            self.assertEqual(heimdallr(DOMAIN, "--fixtures", fx2, "-o", tmp, "--fail-on-change", check=False).returncode, 1)
            self.assertEqual(heimdallr(DOMAIN, "--fixtures", fx2, "-o", tmp, "--fail-on-change", check=False).returncode, 0)

    def test_terminal_output_has_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = heimdallr(DOMAIN, "--fixtures", str(ROOT / "tests/fx1"), "-o", tmp).stdout
            for expected in ("external attack surface monitoring", "HOSTS (", "FINDINGS", "Heimdallr done"):
                self.assertIn(expected, out)


if __name__ == "__main__":
    unittest.main()
