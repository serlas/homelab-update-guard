"""Public behavior of the offline ZFS maintenance gate (synthetic inputs only)."""

import json
from pathlib import Path
import tempfile
import unittest

from test_guard import NOW, ROOT, example, run_cli
import guard


def assess(doc, expected=("system", "files"), at=NOW):
    return guard.evaluate("storage", doc, guard.instant(at), expected)


class StorageGate(unittest.TestCase):
    def test_documented_cli_and_argument_order(self):
        out = run_cli("storage", ROOT / "examples/storage.json", "--at", NOW,
                      "--require-pool", "files", "--require-pool", "system")
        self.assertEqual((out.returncode, out.stderr), (0, ""))
        self.assertEqual(json.loads(out.stdout), {
            "check": "storage", "state": "ok", "reason": "all-requested-pools-passed",
            "pools": [{"position": i, "state": "ok",
                       "reason": "online-no-known-data-errors-and-idle"} for i in (1, 2)]})

    def test_stops_on_health_error_or_busy_scan(self):
        for key, values, reason in [
                ("health", ("DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL", "REMOVED",
                            "SUSPENDED"), "pool-not-online"),
                ("known_data_errors", (1, 5), "known-data-errors"),
                ("scan", ("scrubbing", "resilvering", "paused"), "scan-not-idle")]:
            for value in values:
                with self.subTest(key=key, value=value):
                    doc = example("storage")
                    doc["pools"][0][key] = value
                    report = assess(doc, ("files", "system"))
                    self.assertEqual(report["state"], "hold")
                    self.assertEqual(report["pools"][1], {
                        "position": 2, "state": "hold", "reason": reason})

    def test_absence_or_ambiguous_types_cannot_pass(self):
        for key, values in [("health", (None, {}, "UNKNOWN")), ("scan", (None, [], "completed")),
                            ("known_data_errors", (None, False, 0.0, -1, "0", {}))]:
            for value in values:
                with self.subTest(key=key, value=value):
                    doc = example("storage")
                    doc["pools"][1][key] = value
                    self.assertEqual(assess(doc)["state"], "unknown")
            del doc["pools"][1][key]
            self.assertEqual(assess(doc)["state"], "unknown")

    def test_known_hold_is_not_hidden_by_an_unknown(self):
        doc = example("storage")
        doc["pools"][0]["health"] = "DEGRADED"
        del doc["pools"][1]["scan"]
        report = assess(doc)
        self.assertEqual(report["state"], "hold")
        self.assertEqual([x["state"] for x in report["pools"]], ["hold", "unknown"])

    def test_expected_pool_names_must_come_from_outside_snapshot(self):
        for required in ((), ("files",), ("files", "files"), ("system", "missing"),
                         ("/not/a/path",), ("x"*65,), tuple("p%d" % i for i in range(65))):
            with self.subTest(required=required):
                self.assertEqual(assess(example("storage"), required)["state"], "unknown")
        for records in (None, [], [{}], [None],
                        [{"id": "system"}, {"id": "system"}], [{"id": "x"}] * 65):
            self.assertEqual(assess({**example("storage"), "pools": records})["state"], "unknown")

    def test_time_and_schema_rules_still_apply(self):
        self.assertEqual(assess(example("storage"), at="2030-01-15T10:00:56Z")["reason"],
                         "stale-snapshot")
        self.assertEqual(assess(example("storage"), at="2030-01-15T09:59:54Z")["reason"],
                         "future-or-reversed-observation")
        self.assertEqual(assess({**example("storage"), "schema": True})["state"], "unknown")
        self.assertEqual(assess({**example("storage"), "kind": "catalog"})["state"], "unknown")

    def test_cli_hold_unknown_and_no_names_or_input_echo(self):
        doc = example("storage")
        doc["pools"][0].update(id="private-bay", scan="scrubbing")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "snapshot.json")
            for wanted, expected in ((["private-bay", "files"], 1), (["private-bay"], 2), ([], 2)):
                path.write_text(json.dumps(doc))
                args = [value for name in wanted for value in ("--require-pool", name)]
                out = run_cli("storage", path, "--at", NOW, *args)
                self.assertEqual((out.returncode, out.stderr), (expected, ""))
                self.assertNotIn("private-bay", out.stdout)
                self.assertNotIn("files", out.stdout)

    def test_existing_commands_do_not_silently_ignore_pool_requirement(self):
        out = run_cli("catalog", ROOT / "examples/catalog.json", "--at", NOW,
                      "--require-pool", "private-bay")
        self.assertEqual((out.returncode, json.loads(out.stdout)["reason"]),
                         (2, "required-pools-only-for-storage"))
