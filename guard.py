"""Offline interpreters for normalized maintenance observations; see README.md."""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


class Invalid(ValueError):
    """Invalid or absent evidence, never a successful check."""


def need(condition, reason):
    if not condition:
        raise Invalid(reason)


def number(value, lower=0, upper=2**31 - 1):
    need(type(value) is int and lower <= value <= upper, "invalid-number")
    return value


def object_(value):
    need(isinstance(value, dict), "expected-object")
    return value


def instant(value):
    need(isinstance(value, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value),
        "expected-UTC-time")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise Invalid("invalid-UTC-time") from None


def age(end, start):
    seconds = (end - start).total_seconds()
    need(seconds >= 0, "future-or-reversed-observation")
    return seconds


def choice(value, options):
    need(isinstance(value, str) and value in options, "missing-or-unrecognized-value")
    return value


def result(state, reason, **facts):
    return {"state": state, "reason": reason, **facts}


def plan(doc, observed, at):
    """Two separate roster snapshots; zero is meaningful only on a successful probe."""
    seen = []
    for phase in ("before_pull", "before_redeploy"):
        sample = object_(doc.get(phase))
        if sample.get("probe_ok") is not True:
            return result("unknown", "roster-not-confirmed", phase=phase)
        players = number(sample.get("players"))
        taken = instant(sample.get("at"))
        age(observed, taken)
        need(age(at, taken) <= 120, "stale-roster")
        if players:
            return result("hold", "players-online", phase=phase)
        seen.append(taken)
    need(seen[1] > seen[0], "roster-checks-not-independent-in-time")
    need(age(at, seen[1]) <= 15, "last-roster-check-too-old")
    return result("ok", "two-empty-roster-observations")


def check(doc, observed, at):
    """A running container is not a functional probe: inspect the payload as well."""
    since = instant(doc.get("updated_at"))
    probe = object_(doc.get("probe"))
    taken = instant(probe.get("at"))
    age(observed, taken)
    need(taken > since and age(at, taken) <= 60, "not-a-fresh-post-update-probe")
    status = number(probe.get("status_code"), 100, 599)
    if status != 200:
        return result("hold", "unexpected-http-status")
    # These are the normalized values from a Nextcloud status.php response.
    flags = [probe.get(k) for k in ("installed", "maintenance", "needs_db_upgrade")]
    need(all(type(v) is bool for v in flags), "incomplete-functional-payload")
    if flags != [True, False, False]:
        return result("hold", "application-not-ready")
    return result("ok", "nextcloud-status-probe-passed")


def catalog(doc, observed, at):
    """Diagnose startup; do not turn a nonempty cache into evidence of a recent sync."""
    # The v1 example targets 27.0.x only; no generic TrueNAS API support is implied.
    version = doc.get("release")
    need(isinstance(version, str) and re.fullmatch(r"27\.0\.[0-9]{1,3}", version),
         "outside-example-release-series")
    uptime = age(observed, instant(doc.get("booted_at")))
    engine = choice(doc.get("engine"), ("starting", "running", "stopped", "failed"))
    sync = choice(doc.get("sync"), ("not-observed", "running", "failed", "success"))
    if engine in ("stopped", "failed"):
        return result("hold", "apps-engine-not-running")
    if sync == "failed":
        return result("hold", "catalog-sync-failed")
    if engine == "starting":
        return result("hold", "startup-grace" if uptime <= 300 else "apps-engine-late")
    if sync == "running":
        return result("hold", "catalog-sync-in-progress")
    if sync == "not-observed":
        return result("hold" if uptime <= 300 else "unknown",
                      "startup-grace" if uptime <= 300 else "no-post-boot-sync-evidence")
    elapsed = age(observed, instant(doc.get("sync_finished_at")))
    if elapsed >= uptime:
        return result("unknown", "sync-not-demonstrably-after-boot")
    if number(doc.get("catalog_entries")) == 0:
        return result("hold", "successful-sync-but-empty-catalog")
    return result("ok", "catalog-populated-after-post-boot-sync")


AMD_MIN = 0x0A404108
AMD_CPU = ("AuthenticAMD", 0x19, 0x44, 1)
KERNEL_STATES = {
    "Mitigation: Clear CPU buffers": "full-reported",
    "Mitigation: Clear CPU buffers: user/kernel boundary": "partial-reported",
    "Mitigation: Clear CPU buffers: VM": "partial-reported",
    "Vulnerable": "vulnerable-reported",
    "Vulnerable: No microcode": "vulnerable-reported",
    "Vulnerable: Clear CPU buffers attempted, no microcode": "vulnerable-reported",
    "Not affected": "not-affected-reported",
}


def microcode(doc, observed, at):
    """Report CPU baseline and kernel observations independently, not protection."""
    raw_kernel = doc.get("kernel_tsa")
    kernel = KERNEL_STATES.get(raw_kernel, "unknown") if isinstance(raw_kernel, str) else "unknown"
    facts = {"cpu_baseline": "unknown", "kernel_report": kernel}
    if doc.get("context") != "host":
        return result("unknown", "not-a-declared-host-observation", **facts)
    ids, cpus = doc.get("online_cpu_ids"), doc.get("cpus")
    if not isinstance(ids, list) or not ids or not isinstance(cpus, list):
        return result("unknown", "missing-online-cpu-inventory", **facts)
    try:
        expected = {number(i) for i in ids}
        revisions = {}
        for record in cpus:
            cpu = object_(record)
            i = number(cpu.get("id"))
            need(i not in revisions, "duplicate-cpu-record")
            signature = (cpu.get("vendor"), number(cpu.get("family")),
                         number(cpu.get("model")), number(cpu.get("stepping")))
            need(signature == AMD_CPU, "outside-documented-cpu-signature")
            revision = cpu.get("revision")
            need(isinstance(revision, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", revision),
                 "unknown-microcode-revision")
            revisions[i] = int(revision, 16)
        need(len(ids) == len(expected) and expected == revisions.keys(), "incomplete-cpu-inventory")
    except Invalid as exc:
        return result("unknown", str(exc), **facts)
    lowest = min(revisions.values())
    below = lowest < AMD_MIN
    facts.update(cpu_baseline="below" if below else "met", minimum=f"0x{AMD_MIN:08x}",
                 lowest_observed=f"0x{lowest:08x}", logical_cpus=len(revisions))
    if below or kernel in ("partial-reported", "vulnerable-reported"):
        return result("hold", "baseline-or-kernel-report-needs-review", **facts)
    if kernel != "full-reported":
        return result("unknown", "missing-or-inconclusive-kernel-report", **facts)
    return result("ok", "baseline-met-and-kernel-reports-full", **facts)


CHECKS = {"plan": plan, "check": check, "catalog": catalog, "microcode": microcode}
CODES = {"ok": 0, "hold": 1, "unknown": 2}


def unique_object(pairs):
    items = dict(pairs)
    need(len(items) == len(pairs), "duplicate-JSON-key")
    return items


def evaluate(kind, doc, at):
    try:
        object_(doc)
        need(type(doc.get("schema")) is int and doc["schema"] == 1, "unknown-schema")
        need(doc.get("kind") == kind, "snapshot-kind-mismatch")
        observed = instant(doc.get("observed_at"))
        need(age(at, observed) <= 60, "stale-snapshot")
        return CHECKS[kind](doc, observed, at)
    except Invalid as exc:
        return result("unknown", str(exc))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=CHECKS)
    parser.add_argument("snapshot", type=Path, help="normalized JSON file (max 1 MiB)")
    parser.add_argument("--at", metavar="YYYY-MM-DDTHH:MM:SSZ", help="explicit replay time; default: now")
    args = parser.parse_args(argv)
    try:
        # Only regular input files. No directory walks, network requests or host probes.
        need(args.snapshot.is_file(), "not-a-regular-file")
        with args.snapshot.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        need(len(raw) <= 1024 * 1024, "snapshot-too-large")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                         parse_constant=reject_constant)
        at = instant(args.at) if args.at is not None else datetime.now(timezone.utc)
        report = evaluate(args.kind, doc, at)
    except Invalid as exc:
        report = result("unknown", str(exc))
    except (OSError, UnicodeError, RecursionError, ValueError):
        report = result("unknown", "unreadable-or-invalid-JSON")
    print(json.dumps({"check": args.kind, **report}, sort_keys=True))
    return CODES[report["state"]]


def reject_constant(_):
    raise Invalid("invalid-JSON-constant")


if __name__ == "__main__":
    sys.exit(main())
