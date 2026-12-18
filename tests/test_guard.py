import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import guard


ROOT = Path(__file__).resolve().parents[1]
NOW = "2030-01-15T10:00:00Z"


def example(name):
    return json.loads((ROOT / "examples" / (name + ".json")).read_text())


def interpret(doc, now=NOW):
    return guard.evaluate(doc["kind"], doc, guard.instant(now))


def run_cli(kind, path, *args):
    return subprocess.run([sys.executable, "-B", "-m", "guard", kind, str(path), *args],
                          cwd=ROOT, capture_output=True, text=True, timeout=5)


class PublicCLI(unittest.TestCase):
    def test_examples(self):
        for kind, name, code, reason in [
            ("plan", "empty-roster", 0, "two-empty-roster-observations"),
            ("plan", "player-joined", 1, "players-online"),
            ("check", "nextcloud", 0, "nextcloud-status-probe-passed"),
            ("catalog", "catalog", 0, "catalog-populated-after-post-boot-sync"),
            ("microcode", "rembrandt", 0, "baseline-met-and-kernel-reports-full")]:
            with self.subTest(name=name):
                out = run_cli(kind, ROOT / "examples" / (name + ".json"), "--at", NOW)
                self.assertEqual((out.stderr, out.returncode), ("", code))
                self.assertEqual(json.loads(out.stdout)["reason"], reason)

    def test_invalid_or_sensitive_input_is_not_echoed(self):
        for data in [b"private-text", b'{"a":1,"a":2}', b'{"schema":NaN}', b"[]",
                     b"x" * (1024 * 1024 + 1), b"\xff", b"[" * 1500]:
            with self.subTest(length=len(data)), tempfile.TemporaryDirectory() as temp:
                path = Path(temp, "snapshot.json")
                path.write_bytes(data)
                out = run_cli("check", path)
                self.assertEqual(out.returncode, 2)
                self.assertEqual(out.stderr, "")
                self.assertEqual(json.loads(out.stdout)["state"], "unknown")
                self.assertNotIn("private-text", out.stdout)

    def test_missing_file_or_wrong_kind(self):
        for kind, path in [("catalog", ROOT / "examples" / "rembrandt.json"),
                           ("microcode", ROOT / "absent")]:
            out = run_cli(kind, path, "--at", NOW)
            self.assertEqual(out.returncode, 2)
            self.assertEqual(json.loads(out.stdout)["state"], "unknown")

    def test_stale_snapshot_future_snapshot_and_bad_replay_time(self):
        for time in ("2030-01-15T10:01:01Z", "2030-01-15T09:59:59Z", "not-a-time",
                     "2030-02-31T12:00:00Z"):
            out = run_cli("catalog", ROOT / "examples" / "catalog.json", "--at", time)
            self.assertEqual(out.returncode, 2)

    def test_schema_version_is_explicit(self):
        for version in (True, 1.0, 0, "1", None):
            doc = example("catalog")
            doc["schema"] = version
            self.assertEqual(interpret(doc)["state"], "unknown")


class GameGuard(unittest.TestCase):
    def test_occupied_at_either_stage(self):
        for stage in ("before_pull", "before_redeploy"):
            doc = example("empty-roster")
            doc[stage]["players"] = 1
            self.assertEqual(interpret(doc)["state"], "hold")

    def test_count_is_not_defaulted_or_coerced(self):
        for stage in ("before_pull", "before_redeploy"):
            for count in (None, False, -1, 0.0, "0"):
                doc = example("empty-roster")
                doc[stage]["players"] = count
                self.assertEqual(interpret(doc)["state"], "unknown")
            for ok in (False, None, 1):
                doc = example("empty-roster")
                doc[stage]["probe_ok"] = ok
                self.assertEqual(interpret(doc)["state"], "unknown")

    def test_freshness_and_order(self):
        for stage, value in [("before_pull", "2030-01-15T09:57:59Z"),
                             ("before_redeploy", "2030-01-15T09:59:44Z"),
                             ("before_redeploy", "2030-01-15T09:59:15Z"),
                             ("before_redeploy", "2030-01-15T09:59:14Z"),
                             ("before_redeploy", "2030-01-15T10:00:01Z")]:
            doc = example("empty-roster")
            doc[stage]["at"] = value
            self.assertEqual(interpret(doc)["state"], "unknown")
        self.assertEqual(interpret(example("empty-roster"), "2030-01-15T10:00:14Z")["state"], "unknown")

    def test_missing_check(self):
        doc = example("empty-roster")
        del doc["before_redeploy"]
        self.assertEqual(interpret(doc)["state"], "unknown")


class Functional(unittest.TestCase):
    def test_unhealthy_states(self):
        for field, value in (("status_code", 500), ("status_code", 302), ("installed", False),
                             ("maintenance", True), ("needs_db_upgrade", True)):
            doc = example("nextcloud")
            doc["probe"][field] = value
            self.assertEqual(interpret(doc)["state"], "hold")

    def test_incomplete_or_stale(self):
        for field, value in (("maintenance", 0), ("status_code", True), ("installed", None),
                             ("at", "2030-01-15T09:58:59Z"),
                             ("at", "2030-01-15T10:00:01Z")):
            doc = example("nextcloud")
            doc["probe"][field] = value
            self.assertEqual(interpret(doc)["state"], "unknown")
        for value in ("2030-01-15T09:59:55Z", "2030-01-15T09:59:56Z"):
            doc["probe"] = example("nextcloud")["probe"]
            doc["updated_at"] = value
            self.assertEqual(interpret(doc)["state"], "unknown")


class Catalog(unittest.TestCase):
    def test_startup_cases(self):
        for changes, state, reason in [
            (dict(engine="starting"), "hold", "apps-engine-late"),
            (dict(engine="starting", booted_at="2030-01-15T09:58:00Z"), "hold", "startup-grace"),
            (dict(engine="failed"), "hold", "apps-engine-not-running"),
            (dict(sync="running"), "hold", "catalog-sync-in-progress"),
            (dict(sync="failed"), "hold", "catalog-sync-failed"),
            (dict(sync="not-observed"), "unknown", "no-post-boot-sync-evidence"),
            (dict(sync="not-observed", booted_at="2030-01-15T09:55:00Z"), "hold", "startup-grace"),
            (dict(sync_finished_at="2030-01-15T09:44:59Z"), "unknown", "sync-not-demonstrably-after-boot"),
            (dict(sync_finished_at="2030-01-15T09:45:00Z"), "unknown", "sync-not-demonstrably-after-boot"),
            (dict(catalog_entries=0), "hold", "successful-sync-but-empty-catalog"),
            (dict(release="26.0.5"), "unknown", "outside-example-release-series")]:
            with self.subTest(changes=changes):
                report = interpret({**example("catalog"), **changes})
                self.assertEqual((report["state"], report["reason"]), (state, reason))

    def test_missing_or_malformed(self):
        for field, value in [("sync_finished_at", None), ("engine", True), ("catalog_entries", -1),
                             ("release", True), ("booted_at", "2030-01-15T10:00:01Z")]:
            self.assertEqual(interpret({**example("catalog"), field: value})["state"], "unknown")


class CpuEvidence(unittest.TestCase):
    def test_one_low_revision_is_not_hidden_by_high_revision(self):
        doc = example("rembrandt")
        doc["cpus"][0]["revision"] = "0X0A404109"
        doc["cpus"][1]["revision"] = "0x0a404107"
        self.assertEqual(interpret(doc)["cpu_baseline"], "below")
        self.assertEqual(interpret(doc)["state"], "hold")
        doc["cpus"][1]["revision"] = "0x0a404108"
        self.assertEqual(interpret(doc)["state"], "ok")

    def test_other_cpu_or_non_host_cannot_pass(self):
        for context in ("guest", "container", None, "unknown"):
            doc = example("rembrandt")
            doc["context"] = context
            self.assertEqual(interpret(doc)["cpu_baseline"], "unknown")
        for field, value in [("vendor", "GenuineIntel"), ("family", 26), ("model", 69),
                             ("stepping", True), ("stepping", 2), ("revision", "0x100000000"),
                             ("revision", "not-supplied")]:
            doc = example("rembrandt")
            doc["cpus"][1][field] = value
            self.assertEqual(interpret(doc)["state"], "unknown")

    def test_cpu_coverage(self):
        base = example("rembrandt")
        for ids, cpus in [([], []), ([0, 1], []), ([0], base["cpus"]), ([0, 0], base["cpus"][:1]),
                          ([0, 1], base["cpus"][:1]), ([0], base["cpus"][:1] * 2),
                          (None, base["cpus"]), ([0, False], base["cpus"])]:
            doc = {**base, "online_cpu_ids": ids, "cpus": cpus}
            self.assertEqual(interpret(doc)["cpu_baseline"], "unknown")

    def test_kernel_report_never_assumed_from_revision(self):
        for value, expected in [(None, "unknown"), ("Not affected", "unknown"), ([], "unknown"),
            ("Mitigation: Clear CPU buffers: VM", "hold"),
            ("Mitigation: Clear CPU buffers: user/kernel boundary", "hold"),
            ("Mitigation: Clear CPU buffers: newer unknown mode", "unknown"),
            ("Vulnerable", "hold"), ("Vulnerable: No microcode", "hold"),
            ("Vulnerable: Clear CPU buffers attempted, no microcode", "hold")]:
            report = interpret({**example("rembrandt"), "kernel_tsa": value})
            self.assertEqual((report["cpu_baseline"], report["state"]), ("met", expected))


if __name__ == "__main__":
    unittest.main()
