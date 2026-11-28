#!/usr/bin/env python3

import json
import re
import shlex
import subprocess
import sys
import time
import fcntl
from pathlib import Path
from datetime import datetime, timezone

VERSION = "2.4.1"

BASE = Path("/opt/wazuh-auditor")
REPORT = BASE / "reports/lab-controller-latest.json"
LOCK = BASE / "database/lab-controller.lock"

HOST = "root@192.0.2.44"
KEY = "/etc/wazuh-auditor/ssh/lab_ed25519"

SSH = [
    "ssh",
    "-i", KEY,
    "-o", "BatchMode=yes",
    "-o", "IdentitiesOnly=yes",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "UserKnownHostsFile=/etc/wazuh-auditor/ssh/lab_known_hosts",
    "-o", "ConnectTimeout=10",
    "-o", "ServerAliveInterval=10",
    "-o", "ServerAliveCountMax=3",
    HOST
]

TESTS = [
    {
        "name": "ssh_invalid_user",
        "log": (
            "Nov 27 09:20:00 linux-agent sshd[29205]: "
            "Invalid user test from 192.0.2.10 port 48928"
        ),
        "expected": "5710:5:sshd"
    },
    {
        "name": "ssh_accepted_password",
        "log": (
            "Nov 27 09:20:01 linux-agent sshd[29206]: "
            "Accepted password for test from 192.0.2.10 "
            "port 48929 ssh2"
        ),
        "expected": "5715:3:sshd"
    }
]


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def execute(command, data=None, timeout=120):
    started = time.monotonic()

    try:
        p = subprocess.run(
            command,
            input=data,
            text=True,
            capture_output=True,
            timeout=timeout
        )

        return {
            "returncode": p.returncode,
            "stdout": p.stdout,
            "stderr": p.stderr,
            "duration": round(time.monotonic() - started, 2)
        }

    except (subprocess.TimeoutExpired, OSError) as e:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
            "duration": round(time.monotonic() - started, 2)
        }


def remote(command, data=None, timeout=120):
    return execute(
        SSH + [command],
        data=data,
        timeout=timeout
    )


def version_signature(result):
    return dict(re.findall(
        r'^(WAZUH_VERSION|WAZUH_REVISION|WAZUH_TYPE)="([^"]+)"',
        result["stdout"],
        re.MULTILINE
    ))


def health_check():
    checks = {}

    identity = remote("hostname")
    checks["identity"] = (
        identity["returncode"] == 0
        and identity["stdout"].strip() == "WazuhSandbox"
    )

    if not checks["identity"]:
        return {
            "status": "FAIL",
            "checks": checks
        }

    address=remote("ip -o -4 addr show")
    checks['sandbox_ip']=(address['returncode']==0 and bool(re.search(r'\binet 192\.0\.2\.44/',address['stdout'])))
    if not checks['sandbox_ip']:
        return {'status':'FAIL','checks':checks}

    local_version = execute([
        "/var/ossec/bin/wazuh-control", "info"
    ])

    remote_version = remote(
        "/var/ossec/bin/wazuh-control info"
    )

    local_sig = version_signature(local_version)
    remote_sig = version_signature(remote_version)

    checks["version_match"] = (
        local_version["returncode"] == 0
        and remote_version["returncode"] == 0
        and len(local_sig) == 3
        and local_sig == remote_sig
    )

    manager = remote(
        "systemctl is-active wazuh-manager"
    )

    checks["manager_active"] = (
        manager["returncode"] == 0
        and manager["stdout"].strip() == "active"
    )

    for name, key in (
        ("wazuh-analysisd", "analysisd_active"),
        ("wazuh-db", "wazuh_db_active")
    ):
        result = remote("pgrep -x " + name)
        checks[key] = (
            result["returncode"] == 0
            and bool(result["stdout"].strip())
        )

    memory = remote("free -m")

    return {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "checks": checks,
        "local_version": local_sig,
        "sandbox_version": remote_sig,
        "memory": memory["stdout"]
    }


def run_test(test):
    command = (
        "/var/ossec/bin/wazuh-logtest -U "
        + shlex.quote(test["expected"])
    )

    result = remote(
        command,
        data=test["log"] + "\n",
        timeout=120
    )

    output = result["stdout"] + "\n" + result["stderr"]

    phase3 = output.partition("**Phase 3:")[2]

    mitre_warning = bool(re.search(
        r"WARNING:.*Mitre",
        output,
        re.IGNORECASE
    ))

    mitre_present = bool(re.search(
        r"^\s*mitre\.id:",
        phase3,
        re.MULTILINE
    ))

    passed = (
        result["returncode"] == 0
        and "Unit test OK" in output
    )

    status = "PASS" if passed else "FAIL"

    if passed and mitre_warning:
        status = "HOLD"

    return {
        "name": test["name"],
        "expected": test["expected"],
        "status": status,
        "mitre_warning": mitre_warning,
        "mitre_present": mitre_present,
        "result": result
    }


def save_report(report):
    REPORT.parent.mkdir(parents=True, exist_ok=True)

    temp = REPORT.with_suffix(".tmp")

    temp.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    temp.chmod(0o600)
    temp.replace(REPORT)


def main():
    started = time.monotonic()

    report = {
        "version": VERSION,
        "time": utc_now(),
        "sandbox": "192.0.2.44",
        "status": "HOLD",
        "tests": [],
        "deployment_allowed": False,
        "scope": "sandbox_baseline_only"
    }

    LOCK.parent.mkdir(parents=True, exist_ok=True)

    with LOCK.open("a+") as lock:
        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            print("HOLD: Another lab operation is running")
            return 2

        report["health"] = health_check()

        if report["health"]["status"] == "PASS":
            for test in TESTS:
                result = run_test(test)
                report["tests"].append(result)

                print(
                    result["name"],
                    result["status"]
                )

            statuses = [
                t["status"] for t in report["tests"]
            ]

            if "FAIL" in statuses:
                report["status"] = "FAIL"
            elif "HOLD" in statuses:
                report["status"] = "HOLD"
            elif statuses and all(
                s == "PASS" for s in statuses
            ):
                report["status"] = "PASS"

        else:
            report["status"] = "FAIL"

        report["summary"] = {
            "total": len(report["tests"]),
            "passed": sum(
                t["status"] == "PASS"
                for t in report["tests"]
            ),
            "failed": sum(
                t["status"] == "FAIL"
                for t in report["tests"]
            ),
            "hold": sum(
                t["status"] == "HOLD"
                for t in report["tests"]
            )
        }

        report["duration"] = round(
            time.monotonic() - started, 2
        )

        save_report(report)

        print(json.dumps({
            "version": VERSION,
            "status": report["status"],
            "health": report["health"],
            "summary": report["summary"],
            "report": str(REPORT)
        }, indent=2))

        return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
