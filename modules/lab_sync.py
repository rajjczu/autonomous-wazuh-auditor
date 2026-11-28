#!/usr/bin/env python3

import argparse
import datetime as dt
import fcntl
import json
import os
import shlex
import subprocess
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

import lab_integrity as integrity
import lab_controller as controller

VERSION = "2.5.0-durable-sync"

BASE = Path("/opt/wazuh-auditor")
REPORT = BASE / "reports/lab-sync-latest.json"
LOCK = BASE / "database/lab-controller.lock"

HOST = "root@192.0.2.44"

SSH = integrity.SSH

DIRS = (
    "ruleset",
    "etc/rules",
    "etc/decoders",
    "etc/lists"
)

REMOTE_SCRIPT = 'import json,sys\nsys.path.insert(0,"/opt/wazuh-lab/bin")\nimport sandbox_transaction as tx\ntx.identity()\nstage=sys.argv[1]\njob="txn-sync-"+stage.rsplit("/",1)[-1]\ntx.dispatch({"op":"begin_sync","id":job,"stage":stage,"stage_sha256":tx.sha(tx.canonical(tx.snapshot(stage)))})\nprint(json.dumps(tx.dispatch({"op":"apply_sync","id":job})))\n'


def remote(command, data=None, timeout=300):
    guard='test "$(hostname)" = WazuhSandbox && ip -o -4 addr show | grep -Fq "inet 192.0.2.44/"'
    return subprocess.run(
        SSH + [guard+' && { '+command+'; }'],
        input=data,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=True
    )


def differences(local, sandbox):
    a = local["files"]
    b = sandbox["files"]

    return {
        "missing": sorted(set(a) - set(b)),
        "extra": sorted(set(b) - set(a)),
        "changed": sorted(
            p for p in set(a) & set(b)
            if a[p] != b[p]
        ),
        "ruleset_match": (
            local["ruleset_hash"] is not None
            and local["ruleset_hash"]
                == sandbox["ruleset_hash"]
        )
    }


def equal(diff):
    return (
        not diff["missing"]
        and not diff["extra"]
        and not diff["changed"]
        and diff["ruleset_match"]
    )


def save(report):
    REPORT.parent.mkdir(
        parents=True, exist_ok=True
    )

    with tempfile.NamedTemporaryFile(
        mode="w",
        dir=REPORT.parent,
        delete=False
    ) as f:
        json.dump(report, f, indent=2)
        tmp = Path(f.name)

    tmp.chmod(0o600)
    os.replace(tmp, REPORT)


def main():
    os.umask(0o077)

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "mode",
        choices=["plan", "sync"]
    )
    args = parser.parse_args()

    report = {
        "version": VERSION,
        "time": dt.datetime.now(
            dt.timezone.utc
        ).isoformat(),
        "mode": args.mode,
        "status": "HOLD",
        "deployment_allowed": False,
        "restart_performed": False,
        "direction": "production_to_sandbox"
    }

    with LOCK.open("a+") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            print("HOLD: Lab operation running")
            return 2

        try:
            health = controller.health_check()
            report["health"] = health

            if health["status"] != "PASS":
                raise RuntimeError(
                    "Sandbox health check failed"
                )

            local = integrity.manifest()
            sandbox = integrity.manifest(remote=True)

            if local["errors"] or sandbox["errors"]:
                raise RuntimeError(
                    "Manifest contains errors"
                )

            diff = differences(local, sandbox)
            report["differences"] = diff

            if equal(diff):
                report["status"] = "UP_TO_DATE"

            elif args.mode == "plan":
                report["status"] = "SYNC_REQUIRED"

            else:

                job = uuid.uuid4().hex

                stage = (
                    "/opt/wazuh-lab/snapshots/"
                    + job
                )

                backup = (
                    "/opt/wazuh-lab/auditor-transactions/txn-sync-"
                    + job
                    + "/backup"
                )

                report["stage"] = stage
                report["backup"] = backup

                remote(
                    "mkdir -m 700 -p "
                    + shlex.quote(stage)
                )

                ssh_transport = shlex.join(SSH[:-1])

                subprocess.run([
                    "rsync", "-a",
                    "--relative",
                    "--safe-links",
                    "--rsync-path", 'test "$(hostname)" = WazuhSandbox && ip -o -4 addr show | grep -Fq "inet 192.0.2.44/" && rsync',
                    "-e", ssh_transport,
                    *[
                        "/var/ossec/./" + d + "/"
                        for d in DIRS
                    ],
                    HOST + ":" + stage + "/"
                ], check=True, timeout=300)

                config = Path(
                    "/var/ossec/etc/ossec.conf"
                ).read_text()

                root = ET.fromstring(
                    "<wrapper>" + config + "</wrapper>"
                )

                sections = root.findall(
                    "./ossec_config/ruleset"
                )

                if len(sections) != 1:
                    raise RuntimeError(
                        "Expected one ruleset section"
                    )

                section = ET.tostring(
                    sections[0], encoding="unicode"
                )

                remote(
                    "umask 077; cat > "
                    + shlex.quote(stage + "/ruleset.xml"),
                    section
                )

                remote(
                    "mkdir -p "
                    + shlex.quote(stage + "/etc")
                    + "; printf '%s\\n' "
                    + shlex.quote(
                        "<ossec_config>" + section
                        + "</ossec_config>"
                    )
                    + " > "
                    + shlex.quote(
                        stage + "/etc/ossec.conf"
                    )
                )

                staged_code = (
                    integrity.MANIFEST_CODE.replace(
                        'Path("/var/ossec")',
                        "Path(" + repr(stage) + ")"
                    )
                )

                staged = json.loads(
                    remote(
                        "python3 -",
                        staged_code
                    ).stdout
                )

                if staged["errors"]:
                    raise RuntimeError(
                        "Staged manifest errors"
                    )

                if not equal(
                    differences(local, staged)
                ):
                    raise RuntimeError(
                        "Staged files mismatch"
                    )

                if integrity.manifest() != local:
                    raise RuntimeError(
                        "Production changed during transfer"
                    )

                if integrity.manifest(
                    remote=True
                ) != sandbox:
                    raise RuntimeError(
                        "Sandbox changed during transfer"
                    )

                report["restart_performed"] = True

                result = remote(
                    "python3 - "
                    + shlex.quote(stage)
                    + " "
                    + shlex.quote(backup),
                    REMOTE_SCRIPT,
                    timeout=2400
                )

                report["sync_output"] = (
                    result.stdout[-10000:]
                )

                after = integrity.manifest(
                    remote=True
                )

                current = integrity.manifest()

                report["differences_after"] = (
                    differences(current, after)
                )

                report["health_after"] = (
                    controller.health_check()
                )

                if (
                    not after["errors"]
                    and not current["errors"]
                    and equal(
                        report["differences_after"]
                    )
                    and report["health_after"]["status"]
                        == "PASS"
                ):
                    remote("python3 /opt/wazuh-lab/bin/sandbox_transaction.py",json.dumps({'op':'commit_sync','id':'txn-sync-'+job}))
                    report["status"] = "SYNCED"
                    report["regression_required"] = True

                else:
                    report["status"] = "HOLD"

        except subprocess.CalledProcessError as e:
            report["status"] = "FAIL"
            report["error"] = str(e)
            report["stdout"] = (e.stdout or "")[-10000:]
            report["stderr"] = (e.stderr or "")[-10000:]

        except Exception as e:
            report["status"] = "FAIL"
            report["error"] = str(e)

        save(report)

        print(json.dumps(report, indent=2))

        return 0 if report["status"] in (
            "UP_TO_DATE", "SYNC_REQUIRED", "SYNCED"
        ) else 1


if __name__ == "__main__":
    sys.exit(main())
