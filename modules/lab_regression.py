#!/usr/bin/env python3

import datetime as dt
import fcntl
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import detection_lab as lab
import lab_integrity as integrity
import lab_controller as controller

VERSION = "2.4.3"

BASE = Path("/opt/wazuh-auditor")
REPORT = BASE / "reports/lab-regression-latest.json"
LOCK = BASE / "database/lab-controller.lock"

BIN = "/var/ossec/bin/wazuh-logtest"

SSH = [
    "ssh",
    "-i", "/etc/wazuh-auditor/ssh/lab_ed25519",
    "-o", "BatchMode=yes",
    "-o", "IdentitiesOnly=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "UserKnownHostsFile=/etc/wazuh-auditor/ssh/lab_known_hosts",
    "-o", "ConnectTimeout=10",
    "-o", "ServerAliveInterval=10",
    "-o", "ServerAliveCountMax=3",
    "root@192.0.2.44"
]


def sandbox_runner(command, **kwargs):

    allowed = (
        command == [BIN]
        or (
            len(command) == 3
            and command[0] == BIN
            and command[1] == "-U"
            and re.fullmatch(
                r"[0-9]+:[0-9]+:[A-Za-z0-9_.-]+",
                command[2]
            )
        )
    )

    if not allowed:
        raise ValueError("Command not allowed")

    remote_command = (
        "timeout -k 5s 110s "
        + shlex.join(command)
    )

    kwargs["timeout"] = 130

    return subprocess.run(
        SSH + [remote_command],
        **kwargs
    )


def verify_integrity():

    local = integrity.manifest()
    remote = integrity.manifest(remote=True)

    matched = (
        not local["errors"]
        and not remote["errors"]
        and local["files"] == remote["files"]
        and bool(local["ruleset_hash"])
        and local["ruleset_hash"]
            == remote["ruleset_hash"]
    )

    return {
        "status": "PASS" if matched else "HOLD",
        "production_files": len(local["files"]),
        "sandbox_files": len(remote["files"]),
        "ruleset_match": (
            local["ruleset_hash"] is not None
            and local["ruleset_hash"]
                == remote["ruleset_hash"]
        ),
        "production_errors": local["errors"],
        "sandbox_errors": remote["errors"]
    }, local, remote


def normalize(result):

    warnings = result.get("warnings", [])

    diagnostic = result.get("diagnostic", "")

    warnings += [
        line.strip()
        for line in diagnostic.splitlines()
        if re.search(r'\bWARNING(?:\s*\(\d+\))?:',line)
    ]

    warnings = sorted(set(warnings))

    result["warnings"] = warnings

    result["mitre_warning"] = any(
        re.search(r"mitre", warning, re.I)
        for warning in warnings
    )

    if (
        result["status"] == "PASS"
        and result["mitre_warning"]
    ):
        result["status"] = "HOLD"

    return result


def save(report):

    REPORT.parent.mkdir(
        parents=True, exist_ok=True
    )

    with tempfile.NamedTemporaryFile(
        mode="w",
        dir=REPORT.parent,
        delete=False
    ) as f:

        json.dump(
            report, f,
            indent=2,
            ensure_ascii=False
        )

        tmp = Path(f.name)

    tmp.chmod(0o600)
    os.replace(tmp, REPORT)


def main():

    os.umask(0o077)

    started = time.monotonic()

    report = {
        "version": VERSION,
        "time": dt.datetime.now(
            dt.timezone.utc
        ).isoformat(),
        "status": "HOLD",
        "sandbox": "192.0.2.44",
        "scope": "baseline_regression_only",
        "deployment_allowed": False,
        "results": []
    }

    LOCK.parent.mkdir(
        parents=True, exist_ok=True
    )

    with LOCK.open("a+") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:
            print("HOLD: Lab operation already running")
            return 2

        try:

            report["health"] = (
                controller.health_check()
            )

            if report["health"]["status"] != "PASS":
                raise RuntimeError(
                    "Sandbox health check failed"
                )

            before, local_before, remote_before = (
                verify_integrity()
            )

            report["integrity_before"] = before

            if before["status"] != "PASS":
                raise RuntimeError(
                    "Ruleset integrity mismatch"
                )

            for case in lab.CASES:

                result = normalize(
                    lab.run_case(
                        case,
                        runner=sandbox_runner
                    )
                )

                report["results"].append(result)

                print(
                    result["name"],
                    result["status"],
                    flush=True
                )

            for case in lab.correlation_cases():

                result = normalize(
                    lab.run_sequence(
                        case,
                        runner=sandbox_runner
                    )
                )

                report["results"].append(result)

                print(
                    result["name"],
                    result["status"],
                    flush=True
                )

            after, local_after, remote_after = (
                verify_integrity()
            )

            report["integrity_after"] = after

            report["unchanged_during_tests"] = (
                local_before == local_after
                and remote_before == remote_after
            )

            statuses = [
                r["status"]
                for r in report["results"]
            ]

            if any(
                s in ("ERROR", "FAIL", "REVIEW")
                for s in statuses
            ):
                report["status"] = "FAIL"

            elif (
                "HOLD" in statuses
                or after["status"] != "PASS"
                or not report["unchanged_during_tests"]
            ):
                report["status"] = "HOLD"

            elif (
                len(statuses) == 7
                and all(s == "PASS" for s in statuses)
            ):
                report["status"] = "PASS"

        except Exception as e:

            report["status"] = "HOLD"
            report["error"] = str(e)

        report["summary"] = {
            "total": len(report["results"]),
            "passed": sum(
                r["status"] == "PASS"
                for r in report["results"]
            ),
            "failed": sum(
                r["status"] in (
                    "FAIL", "REVIEW", "ERROR"
                )
                for r in report["results"]
            ),
            "hold": sum(
                r["status"] == "HOLD"
                for r in report["results"]
            )
        }

        report["duration"] = round(
            time.monotonic() - started, 2
        )

        save(report)

        print(json.dumps({
            k: v for k, v in report.items()
            if k != "results"
        }, indent=2))

        return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
