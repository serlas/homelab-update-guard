# Homelab Update Guard

An offline second opinion before and after maintenance. Give it a small JSON snapshot and it tells you **what the observations support**, or why it would wait. It does not update a server.

| Command | Question it answers | Example reason to stop |
| --- | --- | --- |
| `plan` | Were both Minecraft player checks successful and empty? | A player joined between the image pull and redeployment. |
| `check` | Did a Nextcloud functional probe pass **after** the update? | The web server answers, but a database upgrade is still needed. |
| `catalog` | Did the TrueNAS Apps engine start and the catalog populate following a successful sync in this boot? | The last success came from the previous boot. |
| `storage` | Are all explicitly expected ZFS pools online, idle and reporting no known data errors? | A pool is omitted, degraded, or in the middle of resilvering. |
| `microcode` | On one documented AMD CPU signature, what do the reported revisions and Linux TSA status actually say? | One logical CPU is missing or the kernel reports only partial mitigation. |

## Run the examples

Python 3.11+; no installation, dependencies, network or privileges. From the repository directory:

```sh
at=2030-01-15T10:00:00Z  # fixed replay clock for the synthetic examples only
python3 -B -m guard plan examples/empty-roster.json --at "$at"
python3 -B -m guard plan examples/player-joined.json --at "$at"
python3 -B -m guard check examples/nextcloud.json --at "$at"
python3 -B -m guard catalog examples/catalog.json --at "$at"
python3 -B -m guard storage examples/storage.json --require-pool system --require-pool files --at "$at"
python3 -B -m guard microcode examples/rembrandt.json --at "$at"
```

The second command intentionally exits **1**:
```json
{"check":"plan","phase":"before_redeploy","reason":"players-online","state":"hold"}
```

The CLI prints a JSON object; **0** means the narrow check passed, **1** means hold/review, **2** means unknown, unsupported or invalid. Treat **any nonzero** as a stop. A passing result is not an authorization to reboot/redeploy.

## Bring your own observations

The files in [examples/](examples/) are the input contract, **not** raw API responses. Copy one, enter your own normalized observations, then omit `--at` to check against the current UTC time. All timestamps are UTC in whole seconds. A snapshot older than 60 seconds or from the future is rejected. Missing evidence is never inferred from running containers or quiet logs. All observations for a check must apply to the **same target**, update and boot. Input provenance and clock synchronization are the collector's responsibility; this tool does not verify identities or collect telemetry.

* **Minecraft:** Collect `players` (nonnegative integer) twice from successful independent game-status queries, before pull and immediately before redeployment; omit the count or set `probe_ok: false` on any parse/transport error. The first reading must precede the second, neither can be over 120 seconds old and the second must be at most 15 seconds old at decision time. These samples cannot eliminate a player joining after the final check. No command queries or restarts a game server.
* **Nextcloud:** Set `updated_at` to completion time, not the start of the update. From a later request to **that instance’s** `status.php`, record HTTP status and JSON booleans `installed`, `maintenance`, and `needsDbUpgrade` (rename the last to `needs_db_upgrade`). The probe is valid for 60 seconds. A pass does not test login, WebDAV or uploads. [Upstream status endpoint](https://github.com/nextcloud/server/blob/master/status.php).
* **TrueNAS catalog:** This diagnostic models a normalized **27.0.x** Apps startup snapshot; other release series are unknown. Record the engine state, boot time and status of the latest catalog sync job, with its completion time and the number of catalog entries for success. Before a sync has been observed, the first five minutes are a grace window, not a success. Old cached entries cannot substitute for a successful post-boot sync. An in-progress job is reported as in progress, not retried. The five-minute window is a project policy, not a TrueNAS service guarantee. See the [versioned catalog API](https://api.truenas.com/v27.0/api_methods_catalog.html). No API client, resync, reboot or repair is invoked. The tool is fixture-tested, not certified on TrueNAS hardware.
* **AMD microcode/TSA:** For observations made on the physical host, normalize the online logical CPU IDs and the vendor, family, model, stepping and reported revision for **each** ID. Example source fields on Linux are the online mask in `/sys/devices/system/cpu/online`, per-CPU records in `/proc/cpuinfo` and the literal contents (without trailing newline) of `/sys/devices/system/cpu/vulnerabilities/tsa`. `context: "host"` must come from the operator, not from the absence of a hypervisor flag. A VM, container or unknown context cannot attest to host mitigation. Use `"guest"`, `"container"` or `"unknown"` in those cases. A status that is missing, unrecognized or contradictory remains inconclusive.

### ZFS pre-maintenance check

Choose the pools you need **before** collecting the snapshot. Give each a local alias, then pass each alias once with `--require-pool` (1–64 unique IDs; start with an ASCII letter or digit and use at most 64 letters, digits, dots, underscores or hyphens). Do not build that list from the very snapshot being checked: a failed collector might silently omit an unavailable pool. The report requires an exact match; filter unrelated pools out of the input.

From one fresh observation, record the pool's uppercase `health`, nonnegative integer count of **known permanent data errors**, and normalized current `scan` (`idle`, `scrubbing`, `resilvering` or `paused`). Use `idle` for no *current* scan, not for a paused scan. Do not copy a vdev's READ/WRITE/CKSUM counters into the data-error count. Enter zero only if the underlying observation explicitly reports no known data errors. Leave unknown fields absent rather than guessing.

Only ONLINE + zero known data errors + an idle scan passes. Active scans block **as a maintenance policy**, not because a scrub itself is unhealthy. After an exact inventory match, the JSON contains one result per argument in CLI order (1-based `position`, no pool names). A known hold takes precedence over an unknown field; either stops the gate. This preflight does not start a scan, inspect devices, verify backups, assess scrub recency, or certify disk health.

### What the AMD result covers

[AMD’s TSA guidance, Appendix, p. 5](https://www.amd.com/content/dam/amd/en/documents/resources/bulletin/technical-guidance-for-mitigating-transient-scheduler-attacks.pdf#page=5) lists **0x0a404108** as the minimum for **Rembrandt, AMD family 19h / model 44h / stepping 1**. The JSON uses **decimal** family/model/stepping (25/68/1) and a hexadecimal revision. This threshold is not a target for other processors. The CLI compares all supplied online CPU revisions against that one row and interprets the [Linux kernel's TSA status](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/cpu/bugs.c) separately. Neither brand names nor a newer-looking revision from a different CPU are accepted.

`cpu_baseline: "met"` is a comparison, not a security guarantee. A passing check also requires the kernel to report its full mitigation, not just user/kernel or VM coverage. This is not a hardware attestation, a proof against every TSA variant, or an assessment of the separate firmware/SMM advisory [AMD-SB-7072](https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-7072.html). For remediation, use the OEM’s supported signed firmware and supported OS updates following [AMD-SB-7029](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7029.html). No firmware images are distributed and no boot or firmware files are modified.

## Test

```sh
python3 -B -m unittest discover -s tests -v
```

Tests cover replay of the public CLI and deliberate failures: unknown player counts, stale timestamps, pre-update probes, stale catalog cache, incomplete CPU inventories and unfamiliar kernel messages. All fixtures are synthetic. No background observer, logs, remote access or production secrets are required.
